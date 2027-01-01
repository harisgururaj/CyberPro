"""Extract local message content and evaluate explainable phishing indicators."""

from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from ipaddress import ip_address
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit

from .errors import InputError, read_limited


MAX_MESSAGE_LENGTH = 200_000
OCR_HELP = "Install Tesseract 5 with English data and add it to PATH. See OCR setup in README.md."
IMAGE_SIGNATURES = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".bmp": (b"BM",),
    ".tif": (b"II*\x00", b"MM\x00*"),
    ".tiff": (b"II*\x00", b"MM\x00*"),
}
URL = re.compile(r"https?://[^\s<>\x22\x27]+", re.IGNORECASE)
BARE_DOMAIN = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[/:?#]\S*)?", re.IGNORECASE)
URGENCY = re.compile(
    r"\b(?:urgent(?:ly)?|immediately|act now|final (?:notice|warning)|"
    r"within \d+ (?:minutes?|hours?)|account (?:will be |has been )?(?:suspended|locked|closed))\b",
    re.IGNORECASE,
)
CREDENTIAL = re.compile(
    r"\b(?:enter|send|provide|confirm|submit|share|re-?enter|reply with|verify)\s+"
    r"(?:(?:your|the|a)\s+)?(?:password|login details|login credentials|"
    r"credentials|security code|verification code|one-time (?:code|password)|PIN)\b",
    re.IGNORECASE,
)
NEGATED_REQUEST = re.compile(r"\b(?:never|don['’]t|do not|not|avoid|shouldn['’]t)\s+$", re.IGNORECASE)


@dataclass(frozen=True)
class Message:
    text: str
    subject: str = ""
    sender: str = ""
    reply_to: str = ""
    anchors: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Indicator:
    name: str
    explanation: str
    weight: int


@dataclass(frozen=True)
class Assessment:
    message: Message
    level: str
    indicators: tuple[Indicator, ...]


class EmailHTML(HTMLParser):
    """Collect plain text and anchor metadata without loading HTML or its resources."""

    hidden_tags = {"head", "script", "style", "template", "noscript"}
    breaks = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "hr"}

    def __init__(self):
        super().__init__()
        self.text = []
        self.links = []
        self.hidden = []
        self.anchor = None

    def handle_starttag(self, tag, attrs):
        if tag in self.hidden_tags:
            self.hidden.append(tag)
        if self.hidden:
            return
        if tag in self.breaks:
            self.text.append("\n")
        if tag == "a":
            self.anchor = (dict(attrs).get("href") or "", [])

    def handle_endtag(self, tag):
        if self.hidden:
            if tag == self.hidden[-1]:
                self.hidden.pop()
            return
        if tag in self.breaks:
            self.text.append("\n")
        if tag == "a" and self.anchor:
            target, label = self.anchor
            self.links.append(("".join(label).strip(), target))
            self.anchor = None

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)
            if self.anchor:
                self.anchor[1].append(data)


def read_email(path: Path) -> Message:
    if path.suffix.lower() != ".eml":
        raise InputError("Choose an email saved as an .eml file.")
    data = read_limited(path, 8 * 1024 * 1024, "email")
    try:
        email = BytesParser(policy=policy.default).parsebytes(data)
        if not any(field in email for field in ("From", "To", "Subject", "Date", "Message-ID")):
            raise InputError("This file has no recognizable email headers. Try exporting it again as .eml.")
        subject = str(email.get("Subject", ""))
        sender = parseaddr(str(email.get("From", "")))[1]
        reply_to = parseaddr(str(email.get("Reply-To", "")))[1]
        plain_part = email.get_body(preferencelist=("plain",))
        html_part = email.get_body(preferencelist=("html",))
        plain = plain_part.get_content() if plain_part and not plain_part.get_filename() else ""
        html = EmailHTML()
        if html_part and not html_part.get_filename():
            html.feed(html_part.get_content())
            html.close()
    except (ValueError, LookupError, TypeError, RecursionError):
        raise InputError("Could not decode this email. Try exporting it again as .eml.") from None

    body = plain.strip() or "\n".join(line.strip() for line in "".join(html.text).splitlines() if line.strip())
    return Message(body, subject, sender, reply_to, tuple(html.links))


def find_tesseract() -> str | None:
    executable = os.environ.get("CYBERPRO_TESSERACT") or shutil.which("tesseract")
    if executable or sys.prefix == sys.base_prefix:
        return executable
    return shutil.which("tesseract", path=str(Path(sys.executable).parent))


def read_image(path: Path) -> Message:
    signatures = IMAGE_SIGNATURES.get(path.suffix.lower())
    if not signatures:
        raise InputError("Choose a PNG, JPEG, BMP or TIFF image.")
    data = read_limited(path, 16 * 1024 * 1024, "image")
    if not data.startswith(signatures):
        raise InputError("This file does not match its image format. Try exporting it as PNG.")
    tesseract = find_tesseract()
    if not tesseract:
        raise InputError(f"Tesseract was not found. {OCR_HELP}")
    try:
        result = subprocess.run(
            [tesseract, "stdin", "stdout", "-l", "eng", "--psm", "6"],
            input=data,
            capture_output=True,
            timeout=30,
            env={**os.environ, "OMP_THREAD_LIMIT": "1"},
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            check=False,
        )
    except OSError:
        raise InputError(f"Could not start Tesseract. {OCR_HELP}") from None
    except subprocess.TimeoutExpired:
        raise InputError("OCR took over 30 seconds. Try a smaller image cropped to the message.") from None
    if result.returncode:
        if b"traineddata" in result.stderr.lower() or b"language" in result.stderr.lower():
            raise InputError(f"Tesseract could not load its language data. {OCR_HELP}")
        raise InputError("Tesseract could not read this image. Try a clear, single-page PNG.")
    extracted = result.stdout.decode("utf-8", errors="replace").strip()
    if not extracted:
        raise InputError("No text could be read in the image. Try a sharper screenshot or paste the message.")
    return Message(extracted)


def _host(url: str, bare: bool = False) -> str:
    try:
        parts = urlsplit(f"https://{url}" if bare else url)
        if parts.scheme.lower() in {"http", "https"} and parts.hostname:
            return parts.hostname.lower().rstrip(".")
    except ValueError:
        pass
    return ""


def _related(first: str, second: str) -> bool:
    return first == second or first.endswith("." + second) or second.endswith("." + first)


def _ip_host(host: str) -> bool:
    try:
        ip_address(host)
        return True
    except ValueError:
        return False


def assess(message: Message) -> Assessment:
    content = "\n".join((message.subject, message.text)).strip()
    if not content:
        raise InputError("Enter message text or choose an email or screenshot with readable content.")
    if len(content) > MAX_MESSAGE_LENGTH:
        raise InputError(f"The message is too long. Use at most {MAX_MESSAGE_LENGTH:,} characters.")

    indicators = []
    if URGENCY.search(content):
        indicators.append(Indicator("Urgent language", "The message uses time pressure or threatens a loss of access.", 1))
    if any(not NEGATED_REQUEST.search(content[max(0, match.start() - 32):match.start()])
           for match in CREDENTIAL.finditer(content)):
        indicators.append(Indicator("Request for sign-in details", "The message asks for a password, PIN, or verification code.", 2))

    destinations = {_host(match.group().rstrip(".,;!?)")) for match in URL.finditer(content)}
    misleading = None
    for label, target in message.anchors:
        actual = _host(target)
        shown = _host(label, bare=bool(BARE_DOMAIN.fullmatch(label)))
        destinations.add(actual)
        if misleading is None and actual and shown and not _related(shown, actual):
            misleading = Indicator(
                "Misleading link label",
                f"A link displays {shown}, but its stored destination is {actual}.",
                2,
            )
    if misleading:
        indicators.append(misleading)

    destinations.discard("")
    if any(_ip_host(host) for host in destinations):
        indicators.append(Indicator("Numeric link address", "At least one web link uses an IP address in place of a domain name.", 1))

    sender_domain = message.sender.rpartition("@")[2].lower().rstrip(".")
    reply_domain = message.reply_to.rpartition("@")[2].lower().rstrip(".")
    if sender_domain and reply_domain and not _related(sender_domain, reply_domain):
        indicators.append(Indicator("Different reply address", "The From and Reply-To addresses use different domains. Replies go elsewhere.", 1))
    if sender_domain and destinations and not any(_related(sender_domain, host) for host in destinations):
        indicators.append(Indicator("Different link domain", "None of the web link domains match the sender domain. Legitimate third-party links can also do this.", 1))

    score = sum(item.weight for item in indicators)
    level = "High concern" if score >= 4 else "Suspicious" if score else "No indicators found"
    return Assessment(message, level, tuple(indicators))
