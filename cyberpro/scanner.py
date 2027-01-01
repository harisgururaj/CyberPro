"""A read-only, bounded scan for potential secrets and unsafe local settings."""

from dataclasses import dataclass, field
from pathlib import Path
import os
import re
import stat

from .errors import InputError


MAX_FILE = 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_ENTRIES = 20_000
MAX_FINDINGS = 1_000

EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json",
    ".toml", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".properties",
    ".sh", ".ps1", ".rb", ".php", ".java", ".go", ".rs", ".cs",
}
EXCLUDED = {
    ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "env",
    "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", "dist", "build",
    ".next", ".idea", ".gradle", "target", "site-packages",
}
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"}
ASSIGNMENT = re.compile(
    r"""(?<![\w-])["']?(?P<name>[A-Za-z_][\w-]{0,127})["']?\s*"""
    r"""(?:(?::\s*[A-Za-z_][\w.\[\], |]*\s*)?=(?!=)|:)\s*"""
    r"""(?P<quote>["'\x60])(?P<value>(?:\\.|(?!(?P=quote))[^\\\n])+)(?P=quote)"""
)
UNQUOTED_CONFIG = re.compile(
    r"""^\s*(?:export\s+)?(?P<name>[A-Za-z_][\w.-]*)\s*=\s*(?P<value>[^\s#'"\x60]+)\s*(?:[#;].*)?$"""
)
SECRET_NAME = re.compile(
    r"(?:apikey|apitoken|password|passwd|secret|token|privatekey|clientsecret|accesskey|"
    r"accesskeyid|signingkey|encryptionkey)$"
)
PLACEHOLDERS = {
    "changeme", "replaceme", "replace_me", "your_api_key", "your_token", "your_password",
    "example", "placeholder", "none", "null", "false", "true", "undefined", "xxxx",
}
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*(?:PRIVATE KEY)-----")
GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[a-zA-Z0-9]{36,}|github_pat_[a-zA-Z0-9_]{60,})\b")
TLS_DISABLED = re.compile(r"\b(?:ssl\._create_unverified_context\s*\(|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['\x22]?0\b)")
BARE_CONFIG_EXTENSIONS = {".ini", ".cfg", ".conf", ".properties"}
SECRET_NOTE = "A credential-like value appears directly in the file. Review it and load real credentials from a protected setting."


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    kind: str
    detail: str
    masked: bool = False


@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    files: int = 0
    excluded: int = 0
    unsupported: int = 0
    binary_or_encoding: int = 0
    oversized: int = 0
    unreadable: int = 0
    limit_reached: bool = False


def _supported(path: Path) -> bool:
    name = path.name.lower()
    return name not in LOCKFILES and (
        path.suffix.lower() in EXTENSIONS or name == ".env" or name.startswith(".env.")
    )


def _literal_secret(match: re.Match[str]) -> bool:
    name = re.sub(r"[-_.]", "", match["name"].lower())
    value = match["value"].strip()
    return bool(
        SECRET_NAME.search(name) and len(value) >= 4 and value.lower() not in PLACEHOLDERS
        and not value.startswith(("$", "<", "{{", "%", "os.environ")) and "${" not in value
        and set(value) != {"*"}
    )


def _line_findings(line: str, relative: str, number: int, bare: bool):
    if PRIVATE_KEY.search(line):
        yield Finding(relative, number, "Private key material", "A private-key header appears in this file. Keep real private keys outside the project.", True)
    elif GITHUB_TOKEN.search(line) or any(_literal_secret(match) for match in ASSIGNMENT.finditer(line)):
        yield Finding(relative, number, "Possible hard-coded secret", SECRET_NOTE, True)
    elif bare and (match := UNQUOTED_CONFIG.fullmatch(line)) and _literal_secret(match):
        yield Finding(relative, number, "Possible hard-coded secret", SECRET_NOTE, True)
    if TLS_DISABLED.search(line):
        yield Finding(relative, number, "TLS verification setting", "This pattern can switch off certificate validation. Review whether the project verifies server certificates.")


def scan_folder(root: Path) -> ScanReport:
    if not root.is_dir():
        raise InputError("Choose an existing project folder you can read.")

    report = ScanReport()
    entries = bytes_read = 0

    def inaccessible(_error):
        report.unreadable += 1

    try:
        for folder, directories, filenames in os.walk(root, onerror=inaccessible, followlinks=False):
            entries += len(directories) + len(filenames)
            if entries > MAX_ENTRIES:
                report.limit_reached = True
                return report
            base = Path(folder)
            kept = []
            for name in sorted(directories):
                directory = base / name
                if name.lower() in EXCLUDED or directory.is_symlink() or directory.is_junction():
                    report.excluded += 1
                else:
                    kept.append(name)
            directories[:] = kept

            for name in sorted(filenames):
                path = base / name
                try:
                    info = path.lstat()
                    if not stat.S_ISREG(info.st_mode) or path.is_symlink():
                        report.excluded += 1
                        continue
                    if not _supported(path):
                        report.unsupported += 1
                        continue
                    if info.st_size > MAX_FILE:
                        report.oversized += 1
                        continue
                    with path.open("rb") as stream:
                        data = stream.read(MAX_FILE + 1)
                except OSError:
                    report.unreadable += 1
                    continue
                if len(data) > MAX_FILE:
                    report.oversized += 1
                    continue
                bytes_read += len(data)
                if bytes_read > MAX_TOTAL:
                    report.limit_reached = True
                    return report
                try:
                    source = data.decode("utf-8-sig")
                except UnicodeError:
                    report.binary_or_encoding += 1
                    continue
                if re.search(r"[\x00-\x08\x0b\x0e-\x1f]", source):
                    report.binary_or_encoding += 1
                    continue
                report.files += 1
                relative = path.relative_to(root).as_posix()
                bare = path.name.lower().startswith(".env") or path.suffix.lower() in BARE_CONFIG_EXTENSIONS
                for number, line in enumerate(source.splitlines(), 1):
                    report.findings.extend(_line_findings(line, relative, number, bare))
                    if len(report.findings) >= MAX_FINDINGS:
                        report.findings = report.findings[:MAX_FINDINGS]
                        report.limit_reached = True
                        return report
    except OSError:
        raise InputError("Could not scan this folder. Check that you have permission to read it.") from None
    return report
