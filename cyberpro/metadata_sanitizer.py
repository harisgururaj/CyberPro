"""Offline Image, PDF & Office XML Metadata Sanitizer engine.

Supports:
- Images: .jpg, .jpeg, .png, .webp (pure-Python EXIF/GPS/XMP/IPTC/PNG-chunk/WebP-chunk parser,
  with Pillow or Qt QImageReader auto-transposed clean re-encoding)
- PDFs: .pdf (PyMuPDF / pypdf if installed)
- Office XML: .docx, .xlsx, .pptx (stdlib zipfile + xml.etree.ElementTree)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib

from .errors import InputError, read_limited

try:  # Optional: Pillow
    from PIL import Image as _PILImage, ImageOps as _PILImageOps
except ImportError:
    _PILImage = None
    _PILImageOps = None

try:  # Optional: PyMuPDF
    import fitz as _fitz
except ImportError:
    _fitz = None

try:  # Optional: pypdf
    import pypdf as _pypdf
except ImportError:
    _pypdf = None

try:  # Qt image fallback (already in CyberPro desktop venv)
    from PySide6.QtGui import QColor, QImage, QImageReader, QPainter
except ImportError:
    QImage = None
    QImageReader = None
    QPainter = None
    QColor = None


MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MB
IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp"}
PDF_EXTENSIONS = {".pdf"}
OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx"}
SUPPORTED_EXTENSIONS = IMAGE_EXTENSIONS | PDF_EXTENSIONS | OFFICE_EXTENSIONS

RISK_RANK = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}

# EXIF Tag IDs -> (field_name, category, risk_level, score_weight)
IFD0_TAGS: dict[int, tuple[str, str, str, int]] = {
    0x010E: ("ImageDescription", "Comments", "LOW", 8),
    0x010F: ("Make", "Device", "MEDIUM", 12),
    0x0110: ("Model", "Device", "MEDIUM", 14),
    0x0131: ("Software", "History", "MEDIUM", 12),
    0x0132: ("DateTime", "History", "MEDIUM", 12),
    0x013B: ("Artist", "Identity", "HIGH", 24),
    0x013C: ("HostComputer", "Device", "HIGH", 20),
    0x8298: ("Copyright", "Identity", "MEDIUM", 14),
}

EXIF_SUB_TAGS: dict[int, tuple[str, str, str, int]] = {
    0x9003: ("DateTimeOriginal", "History", "MEDIUM", 14),
    0x9004: ("DateTimeDigitized", "History", "LOW", 8),
    0x9286: ("UserComment", "Comments", "MEDIUM", 14),
    0xA430: ("CameraOwnerName", "Identity", "HIGH", 24),
    0xA431: ("BodySerialNumber", "Device", "HIGH", 28),
    0xA433: ("LensMake", "Device", "LOW", 6),
    0xA434: ("LensModel", "Device", "LOW", 8),
    0xA435: ("LensSerialNumber", "Device", "HIGH", 26),
}

TIFF_TYPE_SIZES = {
    1: 1,   # BYTE
    2: 1,   # ASCII
    3: 2,   # SHORT
    4: 4,   # LONG
    5: 8,   # RATIONAL
    7: 1,   # UNDEFINED
    9: 4,   # SLONG
    10: 8,  # SRATIONAL
}


@dataclass(frozen=True)
class MetadataEntry:
    field: str
    category: str
    value: str
    risk: str
    weight: int


@dataclass(frozen=True)
class InspectionReport:
    source: Path
    file_type: str
    size_bytes: int
    score: int
    level: str
    entries: tuple[MetadataEntry, ...]
    summary: str
    category_counts: dict[str, int]
    has_gps: bool


@dataclass(frozen=True)
class SanitizeReport:
    source: Path
    destination: Path
    tags_before: int
    tags_after: int
    tags_removed: int
    bytes_before: int
    bytes_after: int
    bytes_saved: int


def _score_to_level(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "CLEAN"


def _clean_str(value: str, limit: int = 160) -> str:
    cleaned = " ".join(str(value).replace("\x00", "").split())
    if len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned


def default_clean_path(src_path: Path) -> Path:
    """Return the default non-destructive output path: <name>_clean.<ext>."""
    return src_path.with_name(f"{src_path.stem}_clean{src_path.suffix}")


# ── Pure-Python TIFF / EXIF / GPS Parser ─────────────────────────────────

def _read_tiff_value(data: bytes, endian: str, typ: int, count: int, val_offset_bytes: bytes):
    unit = TIFF_TYPE_SIZES.get(typ)
    if not unit or count <= 0 or count > 65536:
        return None
    total = unit * count
    if total <= 4:
        raw = val_offset_bytes[:total]
    else:
        offset = struct.unpack(endian + "I", val_offset_bytes)[0]
        if offset + total > len(data):
            return None
        raw = data[offset : offset + total]

    if typ == 2:  # ASCII
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    if typ == 1:  # BYTE
        return list(raw) if count > 1 else raw[0]
    if typ == 3:  # SHORT
        vals = struct.unpack(endian + "H" * count, raw)
        return vals[0] if count == 1 else list(vals)
    if typ == 4:  # LONG
        vals = struct.unpack(endian + "I" * count, raw)
        return vals[0] if count == 1 else list(vals)
    if typ == 5:  # RATIONAL
        out = []
        for i in range(count):
            num, den = struct.unpack(endian + "II", raw[i * 8 : (i + 1) * 8])
            out.append(num / den if den else 0.0)
        return out[0] if count == 1 else out
    if typ == 7:  # UNDEFINED
        if raw.startswith(b"ASCII\x00\x00\x00"):
            return raw[8:].decode("utf-8", errors="replace").strip("\x00 ")
        try:
            text = raw.decode("utf-8")
            if all(ch.isprintable() or ch in "\r\n\t\x00" for ch in text):
                return text.strip("\x00 ")
        except UnicodeDecodeError:
            pass
        return f"({len(raw)} bytes)"
    if typ == 10:  # SRATIONAL
        out = []
        for i in range(count):
            num, den = struct.unpack(endian + "ii", raw[i * 8 : (i + 1) * 8])
            out.append(num / den if den else 0.0)
        return out[0] if count == 1 else out
    return None


def _read_ifd(data: bytes, endian: str, offset: int) -> dict[int, object]:
    tags: dict[int, object] = {}
    if offset <= 0 or offset + 2 > len(data):
        return tags
    count = struct.unpack(endian + "H", data[offset : offset + 2])[0]
    pos = offset + 2
    for _ in range(min(count, 256)):
        if pos + 12 > len(data):
            break
        tag_id, typ, cnt = struct.unpack(endian + "HHI", data[pos : pos + 8])
        val_bytes = data[pos + 8 : pos + 12]
        val = _read_tiff_value(data, endian, typ, cnt, val_bytes)
        if val is not None:
            tags[tag_id] = val
        pos += 12
    return tags


def _dms_to_decimal(dms, ref: str) -> float | None:
    if not isinstance(dms, list) or len(dms) < 3:
        return None
    deg, mins, secs = float(dms[0]), float(dms[1]), float(dms[2])
    dec = deg + mins / 60.0 + secs / 3600.0
    if ref.upper() in ("S", "W"):
        dec = -dec
    return dec


def _parse_tiff_exif(tiff_bytes: bytes) -> tuple[list[MetadataEntry], bool]:
    entries: list[MetadataEntry] = []
    has_gps = False
    if len(tiff_bytes) < 8:
        return entries, False
    byte_order = tiff_bytes[:2]
    if byte_order == b"II":
        endian = "<"
    elif byte_order == b"MM":
        endian = ">"
    else:
        return entries, False

    magic = struct.unpack(endian + "H", tiff_bytes[2:4])[0]
    if magic != 42:
        return entries, False
    ifd0_offset = struct.unpack(endian + "I", tiff_bytes[4:8])[0]
    ifd0 = _read_ifd(tiff_bytes, endian, ifd0_offset)

    for tag_id, (name, cat, risk, weight) in IFD0_TAGS.items():
        val = ifd0.get(tag_id)
        if val not in (None, ""):
            entries.append(MetadataEntry(name, cat, _clean_str(str(val)), risk, weight))

    exif_offset = ifd0.get(0x8769)
    if isinstance(exif_offset, int):
        exif_ifd = _read_ifd(tiff_bytes, endian, exif_offset)
        for tag_id, (name, cat, risk, weight) in EXIF_SUB_TAGS.items():
            val = exif_ifd.get(tag_id)
            if val not in (None, ""):
                entries.append(MetadataEntry(name, cat, _clean_str(str(val)), risk, weight))

    gps_offset = ifd0.get(0x8825)
    if isinstance(gps_offset, int):
        gps_ifd = _read_ifd(tiff_bytes, endian, gps_offset)
        lat = _dms_to_decimal(gps_ifd.get(2), str(gps_ifd.get(1, "N")))
        lon = _dms_to_decimal(gps_ifd.get(4), str(gps_ifd.get(3, "E")))
        if lat is not None and lon is not None:
            has_gps = True
            lat_dir = "N" if lat >= 0 else "S"
            lon_dir = "E" if lon >= 0 else "W"
            coord_str = f"{abs(lat):.6f}° {lat_dir}, {abs(lon):.6f}° {lon_dir}"
            entries.append(MetadataEntry("GPSCoordinates", "GPS", coord_str, "CRITICAL", 45))
        elif gps_ifd:
            has_gps = True
            entries.append(MetadataEntry("GPSInfo", "GPS", f"{len(gps_ifd)} GPS tag(s) present", "CRITICAL", 40))

        alt = gps_ifd.get(6)
        if isinstance(alt, (int, float)):
            entries.append(MetadataEntry("GPSAltitude", "GPS", f"{alt:.1f} m", "HIGH", 15))
        gps_date = gps_ifd.get(29)
        if isinstance(gps_date, str) and gps_date:
            entries.append(MetadataEntry("GPSDateStamp", "History", _clean_str(gps_date), "MEDIUM", 10))

    return entries, has_gps


def _inspect_jpeg_bytes(data: bytes) -> tuple[list[MetadataEntry], bool]:
    if not data.startswith(b"\xff\xd8"):
        raise InputError("This file does not appear to be a valid JPEG image.")
    entries: list[MetadataEntry] = []
    has_gps = False
    pos = 2
    n = len(data)
    while pos + 4 <= n:
        if data[pos] != 0xFF:
            break
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD9, 0xDA):  # EOI or SOS
            break
        if marker in (0xD8, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if pos + 2 > n:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            break
        seg_data = data[pos + 2 : pos + seg_len]
        pos += seg_len

        if marker == 0xE1:  # APP1
            if seg_data.startswith(b"Exif\x00\x00"):
                exif_entries, gps_flag = _parse_tiff_exif(seg_data[6:])
                entries.extend(exif_entries)
                has_gps = has_gps or gps_flag
            elif seg_data.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
                entries.append(MetadataEntry("XMP Packet", "Embedded", f"{len(seg_data)} bytes of XMP XML", "MEDIUM", 18))
        elif marker == 0xED:  # APP13 IPTC/Photoshop
            entries.append(MetadataEntry("IPTC / Photoshop", "Embedded", f"{len(seg_data)} bytes APP13 block", "MEDIUM", 16))
        elif marker == 0xFE:  # COM
            comment = _clean_str(seg_data.decode("utf-8", errors="replace"))
            if comment:
                entries.append(MetadataEntry("JPEG Comment", "Comments", comment, "LOW", 10))
    return entries, has_gps


def _inspect_png_bytes(data: bytes) -> tuple[list[MetadataEntry], bool]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise InputError("This file does not appear to be a valid PNG image.")
    entries: list[MetadataEntry] = []
    has_gps = False
    pos = 8
    n = len(data)
    while pos + 12 <= n:
        chunk_len = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        chunk_data = data[pos + 8 : pos + 8 + chunk_len]
        pos += 12 + chunk_len
        if chunk_type == b"IEND":
            break
        if chunk_type == b"eXIf":
            exif_entries, gps_flag = _parse_tiff_exif(chunk_data)
            entries.extend(exif_entries)
            has_gps = has_gps or gps_flag
            if not exif_entries:
                entries.append(MetadataEntry("PNG eXIf Chunk", "Embedded", f"{len(chunk_data)} bytes", "MEDIUM", 16))
        elif chunk_type == b"tEXt":
            key, _, val = chunk_data.partition(b"\x00")
            k_str = _clean_str(key.decode("latin-1", errors="replace"), 60) or "tEXt"
            v_str = _clean_str(val.decode("latin-1", errors="replace"))
            risk, wt = _png_text_risk(k_str)
            entries.append(MetadataEntry(f"PNG tEXt:{k_str}", "Embedded", v_str, risk, wt))
        elif chunk_type == b"iTXt":
            key, _, rest = chunk_data.partition(b"\x00")
            k_str = _clean_str(key.decode("utf-8", errors="replace"), 60) or "iTXt"
            v_str = _clean_str(rest.decode("utf-8", errors="replace"))
            risk, wt = _png_text_risk(k_str)
            entries.append(MetadataEntry(f"PNG iTXt:{k_str}", "Embedded", v_str or f"{len(chunk_data)} bytes", risk, wt))
        elif chunk_type == b"zTXt":
            key, _, rest = chunk_data.partition(b"\x00")
            k_str = _clean_str(key.decode("latin-1", errors="replace"), 60) or "zTXt"
            v_str = f"{len(chunk_data)} bytes (compressed)"
            if len(rest) > 1:
                try:
                    v_str = _clean_str(zlib.decompress(rest[1:]).decode("utf-8", errors="replace"))
                except Exception:
                    pass
            risk, wt = _png_text_risk(k_str)
            entries.append(MetadataEntry(f"PNG zTXt:{k_str}", "Embedded", v_str, risk, wt))
    return entries, has_gps


def _png_text_risk(key: str) -> tuple[str, int]:
    low = key.lower()
    if any(tok in low for tok in ("author", "creator", "artist", "owner")):
        return "HIGH", 22
    if any(tok in low for tok in ("gps", "location", "lat", "lon")):
        return "CRITICAL", 40
    if any(tok in low for tok in ("software", "time", "date", "xmp", "exif")):
        return "MEDIUM", 14
    return "LOW", 10


def _inspect_webp_bytes(data: bytes) -> tuple[list[MetadataEntry], bool]:
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise InputError("This file does not appear to be a valid WebP image.")
    entries: list[MetadataEntry] = []
    has_gps = False
    pos = 12
    n = len(data)
    while pos + 8 <= n:
        fourcc = data[pos : pos + 4]
        chunk_len = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        chunk_data = data[pos + 8 : pos + 8 + chunk_len]
        pos += 8 + chunk_len + (chunk_len % 2)
        if fourcc == b"EXIF":
            tiff = chunk_data[6:] if chunk_data.startswith(b"Exif\x00\x00") else chunk_data
            exif_entries, gps_flag = _parse_tiff_exif(tiff)
            entries.extend(exif_entries)
            has_gps = has_gps or gps_flag
            if not exif_entries:
                entries.append(MetadataEntry("WebP EXIF Chunk", "Embedded", f"{len(chunk_data)} bytes", "MEDIUM", 16))
        elif fourcc == b"XMP ":
            entries.append(MetadataEntry("WebP XMP Chunk", "Embedded", f"{len(chunk_data)} bytes of XMP XML", "MEDIUM", 18))
    return entries, has_gps


# ── PDF Inspection & Stripping ───────────────────────────────────────────

PDF_FIELD_MAP: dict[str, tuple[str, str, str, int]] = {
    "author": ("/Author", "Identity", "HIGH", 24),
    "creator": ("/Creator", "History", "MEDIUM", 14),
    "producer": ("/Producer", "History", "MEDIUM", 12),
    "title": ("/Title", "Document", "LOW", 8),
    "subject": ("/Subject", "Document", "LOW", 8),
    "keywords": ("/Keywords", "Document", "LOW", 8),
    "creationDate": ("/CreationDate", "History", "MEDIUM", 12),
    "modDate": ("/ModDate", "History", "MEDIUM", 12),
}


def _inspect_pdf(path: Path) -> list[MetadataEntry]:
    entries: list[MetadataEntry] = []
    if _fitz is not None:
        try:
            doc = _fitz.open(path)
        except Exception:
            raise InputError("Could not open this PDF file.") from None
        try:
            meta = doc.metadata or {}
            for key, (label_name, cat, risk, weight) in PDF_FIELD_MAP.items():
                val = meta.get(key)
                if val and str(val).strip():
                    entries.append(MetadataEntry(label_name, cat, _clean_str(str(val)), risk, weight))
            xmp = doc.get_xml_metadata()
            if xmp and xmp.strip():
                entries.append(MetadataEntry("XMP Metadata Packet", "Embedded", f"{len(xmp)} chars of XMP XML", "MEDIUM", 18))
        finally:
            doc.close()
        return entries

    if _pypdf is not None:
        try:
            reader = _pypdf.PdfReader(str(path))
        except Exception:
            raise InputError("Could not open this PDF file.") from None
        meta = reader.metadata or {}
        for key, (label_name, cat, risk, weight) in PDF_FIELD_MAP.items():
            val = meta.get(label_name)
            if val and str(val).strip():
                entries.append(MetadataEntry(label_name, cat, _clean_str(str(val)), risk, weight))
        if getattr(reader, "xmp_metadata", None):
            entries.append(MetadataEntry("XMP Metadata Packet", "Embedded", "Embedded XMP packet present", "MEDIUM", 18))
        return entries

    raise InputError("PDF inspection requires PyMuPDF or pypdf in the environment.")


def _strip_pdf(src_path: Path, dst_path: Path) -> None:
    if _fitz is not None:
        doc = _fitz.open(src_path)
        try:
            doc.set_metadata({})
            try:
                doc.del_xml_metadata()
            except Exception:
                pass
            doc.save(dst_path, garbage=4, deflate=True)
        finally:
            doc.close()
        return

    if _pypdf is not None:
        reader = _pypdf.PdfReader(str(src_path))
        writer = _pypdf.PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        writer.add_metadata({})
        with dst_path.open("wb") as out:
            writer.write(out)
        return

    raise InputError("PDF sanitization requires PyMuPDF or pypdf in the environment.")


# ── Office XML (.docx / .xlsx / .pptx) Inspection & Stripping ────────────

CORE_FIELDS: dict[str, tuple[str, str, str, int]] = {
    "creator": ("Author (creator)", "Identity", "HIGH", 26),
    "lastModifiedBy": ("Last Modified By", "Identity", "HIGH", 24),
    "title": ("Title", "Document", "LOW", 8),
    "subject": ("Subject", "Document", "LOW", 8),
    "description": ("Description", "Comments", "LOW", 8),
    "keywords": ("Keywords", "Document", "LOW", 8),
    "revision": ("Revision Count", "History", "LOW", 8),
    "created": ("Created Timestamp", "History", "MEDIUM", 12),
    "modified": ("Modified Timestamp", "History", "MEDIUM", 12),
}

APP_FIELDS: dict[str, tuple[str, str, str, int]] = {
    "Company": ("Company", "Identity", "HIGH", 24),
    "Manager": ("Manager", "Identity", "HIGH", 22),
    "Application": ("Application", "History", "MEDIUM", 12),
    "AppVersion": ("App Version", "History", "LOW", 8),
    "Template": ("Template Path", "History", "MEDIUM", 14),
}


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _inspect_office(path: Path) -> list[MetadataEntry]:
    entries: list[MetadataEntry] = []
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            for prop_file, field_map in (("docProps/core.xml", CORE_FIELDS), ("docProps/app.xml", APP_FIELDS)):
                if prop_file not in names:
                    continue
                xml_bytes = zf.read(prop_file)
                try:
                    root = ET.fromstring(xml_bytes)
                except ET.ParseError:
                    continue
                for elem in root:
                    local = _local_tag(elem.tag)
                    if local in field_map and elem.text and elem.text.strip():
                        label_name, cat, risk, weight = field_map[local]
                        entries.append(MetadataEntry(label_name, cat, _clean_str(elem.text), risk, weight))
    except zipfile.BadZipFile:
        raise InputError("This file is not a valid Office Open XML archive.") from None
    except OSError:
        raise InputError("Could not read the Office file.") from None
    return entries


def _blank_office_xml(xml_bytes: bytes, fields_to_blank: set[str]) -> bytes:
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes
    for elem in list(root):
        if _local_tag(elem.tag) in fields_to_blank:
            elem.text = ""
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _strip_office(src_path: Path, dst_path: Path) -> None:
    core_keys = set(CORE_FIELDS.keys())
    app_keys = set(APP_FIELDS.keys())
    try:
        with zipfile.ZipFile(src_path, "r") as zin, zipfile.ZipFile(dst_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                payload = zin.read(item.filename)
                if item.filename == "docProps/core.xml":
                    payload = _blank_office_xml(payload, core_keys)
                elif item.filename == "docProps/app.xml":
                    payload = _blank_office_xml(payload, app_keys)
                zout.writestr(item, payload)
    except zipfile.BadZipFile:
        raise InputError("This file is not a valid Office Open XML archive.") from None


# ── Image Stripping (Pillow or Qt QImageReader Auto-Transform) ───────────

def _strip_image(src_path: Path, dst_path: Path) -> None:
    ext = src_path.suffix.lower()
    if _PILImage is not None and _PILImageOps is not None:
        with _PILImage.open(src_path) as img:
            transposed = _PILImageOps.exif_transpose(img)
            clean = _PILImage.new(transposed.mode, transposed.size)
            clean.putdata(list(transposed.getdata()))
            save_kwargs = {}
            if ext in (".jpg", ".jpeg"):
                if clean.mode not in ("RGB", "L"):
                    clean = clean.convert("RGB")
                save_kwargs["quality"] = 94
            clean.save(dst_path, **save_kwargs)
        return

    if QImageReader is not None and QImage is not None:
        reader = QImageReader(str(src_path))
        reader.setAutoTransform(True)  # Preserves visual orientation from EXIF Orientation tag
        image = reader.read()
        if image.isNull():
            raise InputError("Could not decode the image for sanitization.")
        # Blit pixels onto a fresh QImage so Qt never carries over PNG tEXt / EXIF / XMP metadata
        target_fmt = (
            QImage.Format.Format_ARGB32
            if image.hasAlphaChannel() and ext in (".png", ".webp")
            else QImage.Format.Format_RGB32
        )
        clean = QImage(image.size(), target_fmt)
        clean.fill(0)
        painter = QPainter(clean)
        painter.drawImage(0, 0, image)
        painter.end()
        fmt = "JPEG" if ext in (".jpg", ".jpeg") else ext.lstrip(".").upper()
        quality = 94 if fmt == "JPEG" else -1
        if not clean.save(str(dst_path), fmt, quality):
            raise InputError(f"Could not save sanitized {fmt} image to destination.")
        return

    raise InputError("Image sanitization requires Pillow or PySide6 QtGui.")


# ── Public API ───────────────────────────────────────────────────────────

def inspect_file(path: Path) -> InspectionReport:
    """Inspect an image, PDF, or Office XML file and score privacy metadata exposure."""
    path = Path(path)
    ext = path.suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise InputError(
            "Unsupported file type. Choose a .jpg, .jpeg, .png, .webp, .pdf, .docx, .xlsx, or .pptx file."
        )

    data = read_limited(path, MAX_FILE_BYTES, "file")
    size_bytes = len(data)
    has_gps = False

    if ext in (".jpg", ".jpeg"):
        entries, has_gps = _inspect_jpeg_bytes(data)
        file_type = "JPEG Image"
    elif ext == ".png":
        entries, has_gps = _inspect_png_bytes(data)
        file_type = "PNG Image"
    elif ext == ".webp":
        entries, has_gps = _inspect_webp_bytes(data)
        file_type = "WebP Image"
    elif ext in PDF_EXTENSIONS:
        entries = _inspect_pdf(path)
        file_type = "PDF Document"
    else:
        entries = _inspect_office(path)
        file_type = f"Office {ext.upper().lstrip('.')}"

    entries.sort(key=lambda e: (-RISK_RANK.get(e.risk, 0), -e.weight, e.field))
    score = min(100, sum(e.weight for e in entries))
    level = _score_to_level(score)

    category_counts: dict[str, int] = {}
    for entry in entries:
        category_counts[entry.category] = category_counts.get(entry.category, 0) + 1

    if not entries:
        summary = f"No privacy-sensitive metadata tags found in this {file_type}."
    elif has_gps:
        summary = (
            f"{len(entries)} metadata tag{'s' if len(entries) != 1 else ''} found, including exact GPS location. "
            f"Strip metadata before sharing."
        )
    else:
        summary = (
            f"{len(entries)} metadata tag{'s' if len(entries) != 1 else ''} found across "
            f"{len(category_counts)} categor{'ies' if len(category_counts) != 1 else 'y'}. "
            f"Export a clean copy before sharing."
        )

    return InspectionReport(
        source=path,
        file_type=file_type,
        size_bytes=size_bytes,
        score=score,
        level=level,
        entries=tuple(entries),
        summary=summary,
        category_counts=category_counts,
        has_gps=has_gps,
    )


def strip_metadata(src_path: Path, dst_path: Path) -> SanitizeReport:
    """Strip metadata from src_path and save a clean copy to dst_path without overwriting src_path."""
    src_path = Path(src_path)
    dst_path = Path(dst_path)
    if src_path.resolve() == dst_path.resolve():
        raise InputError("Choose a separate output path so the original file is never overwritten.")

    before_report = inspect_file(src_path)
    ext = src_path.suffix.lower()

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    if ext in IMAGE_EXTENSIONS:
        _strip_image(src_path, dst_path)
    elif ext in PDF_EXTENSIONS:
        _strip_pdf(src_path, dst_path)
    elif ext in OFFICE_EXTENSIONS:
        _strip_office(src_path, dst_path)
    else:
        raise InputError("Unsupported file type for metadata stripping.")

    after_report = inspect_file(dst_path)
    tags_before = len(before_report.entries)
    tags_after = len(after_report.entries)
    bytes_before = before_report.size_bytes
    bytes_after = after_report.size_bytes

    return SanitizeReport(
        source=src_path,
        destination=dst_path,
        tags_before=tags_before,
        tags_after=tags_after,
        tags_removed=max(0, tags_before - tags_after),
        bytes_before=bytes_before,
        bytes_after=bytes_after,
        bytes_saved=bytes_before - bytes_after,
    )


# ── Pure-Python EXIF Builder for Instant Offline Demo ────────────────────

def _build_demo_exif_app1() -> bytes:
    """Build a valid little-endian TIFF/EXIF APP1 payload with Camera, Author, Serial, Timestamp, and GPS."""
    endian = "<"

    def make_ifd_block(entries_spec: list[tuple[int, int, int, bytes]], data_start: int) -> tuple[bytes, bytes]:
        # entries_spec: (tag_id, typ, count, raw_value_bytes)
        entries_spec = sorted(entries_spec, key=lambda x: x[0])
        ifd_size = 2 + len(entries_spec) * 12 + 4
        extra = bytearray()
        table = bytearray(struct.pack(endian + "H", len(entries_spec)))
        for tag_id, typ, count, raw in entries_spec:
            if len(raw) <= 4:
                val_field = raw.ljust(4, b"\x00")
            else:
                offset = data_start + ifd_size + len(extra)
                val_field = struct.pack(endian + "I", offset)
                extra.extend(raw)
                if len(extra) % 2:
                    extra.append(0)
            table.extend(struct.pack(endian + "HHI", tag_id, typ, count))
            table.extend(val_field)
        table.extend(struct.pack(endian + "I", 0))  # next IFD = 0
        return bytes(table), bytes(extra)

    def ascii_bytes(s: str) -> tuple[int, int, bytes]:
        b = s.encode("ascii") + b"\x00"
        return 2, len(b), b

    def dms_rationals(deg: int, mins: int, secs_hundredths: int) -> tuple[int, int, bytes]:
        raw = struct.pack(endian + "IIIIII", deg, 1, mins, 1, secs_hundredths, 100)
        return 5, 3, raw

    # Prepare Exif Sub-IFD & GPS IFD payloads first to compute exact offsets
    header = b"II" + struct.pack(endian + "HI", 42, 8)

    ifd0_specs_base = [
        (0x010F, *ascii_bytes("Canon")),
        (0x0110, *ascii_bytes("EOS R5 Mark II")),
        (0x0131, *ascii_bytes("Adobe Lightroom Classic 14.2")),
        (0x0132, *ascii_bytes("2026:11:14 09:42:18")),
        (0x013B, *ascii_bytes("Alex Rivera (Campus Research Lab)")),
        (0x8298, *ascii_bytes("Copyright 2026 Alex Rivera")),
    ]
    # Reserve two pointer tags in IFD0: 0x8769 (ExifIFD) and 0x8825 (GPSIFD)
    placeholder_ifd0_table, placeholder_ifd0_extra = make_ifd_block(
        ifd0_specs_base + [(0x8769, 4, 1, b"\x00\x00\x00\x00"), (0x8825, 4, 1, b"\x00\x00\x00\x00")],
        data_start=8,
    )
    exif_ifd_offset = 8 + len(placeholder_ifd0_table) + len(placeholder_ifd0_extra)

    exif_specs = [
        (0x9003, *ascii_bytes("2026:11:14 09:42:18")),
        (0xA430, *ascii_bytes("Alex Rivera")),
        (0xA431, *ascii_bytes("SN-4920-8831-CR5")),
        (0xA434, *ascii_bytes("RF 24-70mm F2.8L IS USM")),
    ]
    exif_table, exif_extra = make_ifd_block(exif_specs, data_start=exif_ifd_offset)
    gps_ifd_offset = exif_ifd_offset + len(exif_table) + len(exif_extra)

    # 37.7749° N, 122.4194° W (San Francisco demo coordinates)
    gps_specs = [
        (1, *ascii_bytes("N")),
        (2, *dms_rationals(37, 46, 2964)),
        (3, *ascii_bytes("W")),
        (4, *dms_rationals(122, 25, 984)),
        (6, 5, 1, struct.pack(endian + "II", 52, 1)),
        (29, *ascii_bytes("2026:11:14")),
    ]
    gps_table, gps_extra = make_ifd_block(gps_specs, data_start=gps_ifd_offset)

    # Rebuild IFD0 with exact ExifIFD & GPSIFD offsets
    ifd0_specs_final = ifd0_specs_base + [
        (0x8769, 4, 1, struct.pack(endian + "I", exif_ifd_offset)),
        (0x8825, 4, 1, struct.pack(endian + "I", gps_ifd_offset)),
    ]
    ifd0_table, ifd0_extra = make_ifd_block(ifd0_specs_final, data_start=8)

    tiff_payload = header + ifd0_table + ifd0_extra + exif_table + exif_extra + gps_table + gps_extra
    app1_body = b"Exif\x00\x00" + tiff_payload
    return b"\xff\xe1" + struct.pack(">H", len(app1_body) + 2) + app1_body


def _render_base_jpeg(dst_path: Path, width: int = 320, height: int = 200) -> bytes:
    """Create a clean base JPEG in memory or temp file using Pillow or Qt QImage."""
    if _PILImage is not None:
        img = _PILImage.new("RGB", (width, height), (28, 36, 52))
        img.save(dst_path, format="JPEG", quality=90)
        return dst_path.read_bytes()

    if QImage is not None:
        img = QImage(width, height, QImage.Format.Format_RGB32)
        img.fill(QColor(24, 34, 52))
        if QPainter is not None:
            painter = QPainter(img)
            painter.fillRect(24, 24, width - 48, height - 48, QColor(154, 52, 18))
            painter.fillRect(60, 56, width - 120, height - 112, QColor(217, 119, 6))
            painter.end()
        if not img.save(str(dst_path), "JPEG", 90):
            raise InputError("Could not generate synthetic demo JPEG image.")
        return dst_path.read_bytes()

    raise InputError("Demo image generation requires Pillow or PySide6 QtGui.")


def create_demo_image(temp_path: Path | None = None) -> Path:
    """Generate a synthetic JPEG with realistic camera, author, serial, and GPS EXIF metadata."""
    if temp_path is None:
        temp_dir = Path(tempfile.gettempdir()) / "cyberpro_demo"
        temp_dir.mkdir(parents=True, exist_ok=True)
        dst = temp_dir / "campus_field_photo.jpg"
    else:
        dst = Path(temp_path)
        dst.parent.mkdir(parents=True, exist_ok=True)

    base_jpeg = _render_base_jpeg(dst)
    if not base_jpeg.startswith(b"\xff\xd8"):
        raise InputError("Failed to build valid JPEG header for demo image.")

    app1_exif = _build_demo_exif_app1()
    injected = base_jpeg[:2] + app1_exif + base_jpeg[2:]
    dst.write_bytes(injected)
    return dst
