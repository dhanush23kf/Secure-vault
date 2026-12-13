"""File validation, GridFS storage, and safe non-original document preview generation."""

from __future__ import annotations

import hashlib
import io
import threading
import zipfile
from collections import OrderedDict
from pathlib import Path
from typing import Any, Iterator

import pymupdf
from PIL import Image, UnidentifiedImageError
from werkzeug.utils import secure_filename

from app.extensions import get_gridfs

ALLOWED_EXTENSIONS: dict[str, set[str]] = {
    "pdf": {"application/pdf"},
    "docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
        "application/octet-stream",
    },
    "xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/zip",
        "application/octet-stream",
    },
    "pptx": {
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/zip",
        "application/octet-stream",
    },
    "txt": {"text/plain"},
    "png": {"image/png"},
    "jpg": {"image/jpeg"},
    "jpeg": {"image/jpeg"},
}

CANONICAL_MIME_BY_EXT: dict[str, str] = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "txt": "text/plain; charset=utf-8",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
}


class FileValidationError(ValueError):
    """Raised when an uploaded file fails extension, MIME, magic-byte, or size validation."""


def sanitize_upload_filename(raw_filename: str | None) -> tuple[str, str]:
    """Validate and sanitize a user-supplied filename. Returns (sanitized_name, extension)."""
    if not raw_filename or "\x00" in raw_filename:
        raise FileValidationError("Invalid filename.")

    base_name = Path(raw_filename).name
    sanitized = secure_filename(base_name)
    if not sanitized or "." not in sanitized:
        raise FileValidationError("File must have a valid name and supported extension.")

    ext = sanitized.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise FileValidationError(
            "Unsupported file type. Allowed formats: PDF, DOCX, XLSX, PPTX, TXT, PNG, JPG, JPEG."
        )
    return sanitized, ext


def _validate_office_zip(data: bytes, required_prefix: str) -> None:
    if not data.startswith(b"PK\x03\x04"):
        raise FileValidationError("File signature does not match an Office Open XML document.")
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = zf.namelist()
            if "[Content_Types].xml" not in names or not any(
                n.startswith(required_prefix) for n in names
            ):
                raise FileValidationError("Invalid Office Open XML structure.")
    except zipfile.BadZipFile as exc:
        raise FileValidationError("Corrupted or spoofed Office document.") from exc


def validate_file_content(
    *,
    data: bytes,
    raw_filename: str | None,
    declared_mime: str | None,
    max_size: int,
) -> tuple[str, str, str, str]:
    """Validate filename, size, declared MIME, and actual magic bytes/structure.

    Returns (sanitized_filename, extension, canonical_mime, sha256_digest).
    """
    sanitized, ext = sanitize_upload_filename(raw_filename)

    if not data:
        raise FileValidationError("Uploaded file is empty.")
    if len(data) > max_size:
        raise FileValidationError(f"File exceeds maximum allowed size of {max_size // (1024 * 1024)} MB.")

    mime_clean = (declared_mime or "").split(";")[0].strip().lower()
    if mime_clean and mime_clean not in ALLOWED_EXTENSIONS[ext]:
        raise FileValidationError("Declared MIME type does not match file extension.")

    if ext == "pdf":
        if not data.lstrip().startswith(b"%PDF-"):
            raise FileValidationError("File signature does not match a valid PDF document.")
        try:
            with pymupdf.open(stream=data, filetype="pdf") as pdf_doc:
                if pdf_doc.page_count < 1:
                    raise FileValidationError("PDF contains no pages.")
        except FileValidationError:
            raise
        except Exception as exc:
            raise FileValidationError("Invalid or corrupted PDF file.") from exc

    elif ext == "png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise FileValidationError("File signature does not match a valid PNG image.")
        try:
            with Image.open(io.BytesIO(data)) as img:
                img.verify()
        except (UnidentifiedImageError, Exception) as exc:
            raise FileValidationError("Invalid or corrupted PNG image.") from exc

    elif ext in {"jpg", "jpeg"}:
        if not data.startswith(b"\xff\xd8\xff"):
            raise FileValidationError("File signature does not match a valid JPEG image.")
        try:
            with Image.open(io.BytesIO(data)) as img:
                img.verify()
        except (UnidentifiedImageError, Exception) as exc:
            raise FileValidationError("Invalid or corrupted JPEG image.") from exc

    elif ext == "txt":
        if b"\x00" in data:
            raise FileValidationError("Binary data is not permitted in TXT uploads.")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FileValidationError("TXT file must be valid UTF-8 text.") from exc

    elif ext == "docx":
        _validate_office_zip(data, "word/")
    elif ext == "xlsx":
        _validate_office_zip(data, "xl/")
    elif ext == "pptx":
        _validate_office_zip(data, "ppt/")

    sha256_digest = hashlib.sha256(data).hexdigest()
    return sanitized, ext, CANONICAL_MIME_BY_EXT[ext], sha256_digest


class StorageService:
    """GridFS storage and safe preview generator."""

    @staticmethod
    def store_bytes(*, data: bytes, internal_name: str, content_type: str) -> Any:
        """Write document bytes to GridFS and return the GridFS file_id."""
        fs = get_gridfs()
        return fs.put(data, filename=internal_name, content_type=content_type)

    @staticmethod
    def delete_file(gridfs_file_id: Any) -> None:
        """Remove a GridFS file if it exists."""
        fs = get_gridfs()
        try:
            if fs.exists(gridfs_file_id):
                fs.delete(gridfs_file_id)
        except Exception:
            pass

    @staticmethod
    def read_bytes(gridfs_file_id: Any) -> bytes:
        """Read all bytes of a stored GridFS file for server-side preview generation."""
        fs = get_gridfs()
        grid_out = fs.get(gridfs_file_id)
        try:
            return grid_out.read()
        finally:
            grid_out.close()

    @staticmethod
    def iter_chunks(gridfs_file_id: Any, chunk_size: int = 65536) -> Iterator[bytes]:
        """Stream chunks from GridFS without loading the entire file at once."""
        fs = get_gridfs()
        grid_out = fs.get(gridfs_file_id)
        try:
            while True:
                chunk = grid_out.read(chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            grid_out.close()

    @staticmethod
    def generate_safe_preview_metadata(doc: dict[str, Any]) -> dict[str, Any]:
        """Generate safe non-original preview payload (never returns raw original binary)."""
        ext = doc.get("extension", "").lower()

        if ext in {"png", "jpg", "jpeg"}:
            return {
                "preview_type": "pages",
                "page_count": 1,
                "max_preview_pages": 1,
            }

        data = StorageService.read_bytes(doc["gridfs_file_id"])

        if ext == "pdf":
            with pymupdf.open(stream=data, filetype="pdf") as pdf_doc:
                page_count = pdf_doc.page_count
            return {
                "preview_type": "pages",
                "page_count": page_count,
                "max_preview_pages": min(page_count, 50),
            }

        if ext == "txt":
            text = data.decode("utf-8", errors="replace")
            truncated = len(text) > 200000
            return {
                "preview_type": "text",
                "content": text[:200000],
                "truncated": truncated,
            }

        if ext == "docx":
            import docx

            word_doc = docx.Document(io.BytesIO(data))
            paragraphs = [p.text for p in word_doc.paragraphs if p.text.strip()]
            tables: list[list[list[str]]] = []
            for tbl in word_doc.tables[:20]:
                rows = [[cell.text.strip() for cell in row.cells] for row in tbl.rows[:50]]
                tables.append(rows)
            return {
                "preview_type": "docx",
                "paragraphs": paragraphs[:500],
                "tables": tables,
            }

        if ext == "xlsx":
            try:
                import openpyxl

                wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
                sheets: list[dict[str, Any]] = []
                try:
                    for sheet_name in wb.sheetnames[:10]:
                        ws = wb[sheet_name]
                        rows: list[list[str]] = []
                        for idx, row in enumerate(ws.iter_rows(values_only=True)):
                            if idx >= 100:
                                break
                            rows.append(["" if v is None else str(v) for v in row[:30]])
                        sheets.append({"name": sheet_name, "rows": rows})
                finally:
                    wb.close()
                return {"preview_type": "xlsx", "sheets": sheets}
            except ImportError:
                return _extract_xlsx_xml_preview(data)

        if ext == "pptx":
            try:
                from pptx import Presentation

                prs = Presentation(io.BytesIO(data))
                slides: list[dict[str, Any]] = []
                for idx, slide in enumerate(prs.slides, start=1):
                    if idx > 60:
                        break
                    texts: list[str] = []
                    for shape in slide.shapes:
                        if getattr(shape, "has_text_frame", False):
                            txt = shape.text_frame.text.strip()
                            if txt:
                                texts.append(txt)
                    slides.append({"slide_number": idx, "texts": texts})
                return {"preview_type": "pptx", "slides": slides}
            except ImportError:
                return _extract_pptx_xml_preview(data)

        raise FileValidationError("Preview unsupported for this format.")

    _PREVIEW_CACHE: OrderedDict[tuple[str, int], bytes] = OrderedDict()
    _PREVIEW_CACHE_LOCK = threading.Lock()
    _PREVIEW_CACHE_MAX_ITEMS = 64

    @staticmethod
    def render_safe_preview_page_png(doc: dict[str, Any], page_number: int) -> bytes:
        """Render a sanitized PNG preview page for PDF or image documents (never original bytes)."""
        ext = doc.get("extension", "").lower()
        cache_key = (str(doc["gridfs_file_id"]), int(page_number))

        with StorageService._PREVIEW_CACHE_LOCK:
            cached = StorageService._PREVIEW_CACHE.get(cache_key)
            if cached is not None:
                StorageService._PREVIEW_CACHE.move_to_end(cache_key)
                return cached

        data = StorageService.read_bytes(doc["gridfs_file_id"])
        rendered: bytes | None = None

        if ext == "pdf":
            with pymupdf.open(stream=data, filetype="pdf") as pdf_doc:
                if page_number < 1 or page_number > pdf_doc.page_count:
                    raise ValueError("Requested page number is out of range.")
                page = pdf_doc.load_page(page_number - 1)
                pix = page.get_pixmap(dpi=115, alpha=False)
                rendered = pix.tobytes("png")
        elif ext in {"png", "jpg", "jpeg"}:
            if page_number != 1:
                raise ValueError("Image preview only has page 1.")
            with Image.open(io.BytesIO(data)) as img:
                rgb_img = img.convert("RGB")
                # Cap preview resolution and strip all metadata/EXIF by re-encoding to PNG
                rgb_img.thumbnail((1600, 1600))
                out = io.BytesIO()
                rgb_img.save(out, format="PNG", compress_level=1)
                rendered = out.getvalue()
        else:
            raise ValueError("Page image rendering is only available for PDF and image files.")

        with StorageService._PREVIEW_CACHE_LOCK:
            StorageService._PREVIEW_CACHE[cache_key] = rendered
            StorageService._PREVIEW_CACHE.move_to_end(cache_key)
            while len(StorageService._PREVIEW_CACHE) > StorageService._PREVIEW_CACHE_MAX_ITEMS:
                StorageService._PREVIEW_CACHE.popitem(last=False)

        return rendered


def _safe_xml_fromstring(xml_bytes: bytes):
    """Parse OOXML safely after rejecting DOCTYPE/ENTITY declarations."""
    import xml.etree.ElementTree as ET

    if b"<!DOCTYPE" in xml_bytes or b"<!ENTITY" in xml_bytes:
        raise FileValidationError("Unsafe XML DOCTYPE/ENTITY declaration detected.")
    return ET.fromstring(xml_bytes)


def _extract_xlsx_xml_preview(data: bytes) -> dict[str, Any]:
    """Read-only fallback parser for XLSX workbooks via stdlib ZipFile + XML."""
    sheets: list[dict[str, Any]] = []
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            root = _safe_xml_fromstring(zf.read("xl/sharedStrings.xml"))
            for si in root:
                parts = [el.text for el in si.iter() if el.tag.endswith("}t") and el.text]
                shared_strings.append("".join(parts))

        sheet_files = sorted(
            n for n in zf.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
        )[:10]
        for idx, name in enumerate(sheet_files, start=1):
            ws_root = _safe_xml_fromstring(zf.read(name))
            rows: list[list[str]] = []
            for r_idx, row_el in enumerate(ws_root.iter()):
                if not row_el.tag.endswith("}row"):
                    continue
                if r_idx >= 100:
                    break
                row_vals: list[str] = []
                for cell in row_el:
                    if not cell.tag.endswith("}c"):
                        continue
                    cell_type = cell.attrib.get("t", "")
                    v_el = next((c for c in cell if c.tag.endswith("}v")), None)
                    val = v_el.text if v_el is not None and v_el.text is not None else ""
                    if cell_type == "s" and val.isdigit() and int(val) < len(shared_strings):
                        val = shared_strings[int(val)]
                    row_vals.append(val)
                if row_vals:
                    rows.append(row_vals[:30])
            sheets.append({"name": f"Sheet{idx}", "rows": rows})
    return {"preview_type": "xlsx", "sheets": sheets}


def _extract_pptx_xml_preview(data: bytes) -> dict[str, Any]:
    """Read-only fallback parser for PPTX presentations via stdlib ZipFile + XML."""
    slides: list[dict[str, Any]] = []
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        slide_files = sorted(
            n for n in zf.namelist() if n.startswith("ppt/slides/slide") and n.endswith(".xml")
        )[:60]
        for idx, name in enumerate(slide_files, start=1):
            root = _safe_xml_fromstring(zf.read(name))
            texts = [el.text.strip() for el in root.iter() if el.tag.endswith("}t") and el.text and el.text.strip()]
            slides.append({"slide_number": idx, "texts": texts})
    return {"preview_type": "pptx", "slides": slides}
