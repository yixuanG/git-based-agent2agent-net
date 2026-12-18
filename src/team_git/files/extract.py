"""Deterministic text extraction for attachments (MD / TXT / HTML / PDF / DOCX).

Every result carries exactly one status that the publish gate (layer 5) acts on:

- ``extractable_ok``          text fully extracted -> must pass gitleaks + Chinese PII scan
- ``corrupt_or_encrypted``    an expected-text format failed to parse (encrypted / damaged) -> HOLD
- ``scanned_or_empty_pdf``    PDF has pages but (almost) no selectable text -> unscannable binary -> ``confirm``
- ``binary_unscannable``      images, archives, XLSX/PPTX, audio/video, unknown -> ``confirm``

Two texts are produced:

- ``text``      display / search text (visible prose only)
- ``scan_text`` security-scan text: a superset that also carries everything a secret could hide in —
  the full decoded HTML source (``<script>``/``<style>``/attributes) and the raw XML of every ``word/*.xml`` part
  of a DOCX (content controls, text boxes, foot/end notes, comments, headers/footers).

DOCX/ZIP reads are bounded (member count + total uncompressed bytes) against zip bombs; any pypdf warning or
error is treated as damage (fail closed). Extraction is pure: same bytes in -> same text out.
"""

from __future__ import annotations

import io
import logging
import unicodedata
import warnings
import zipfile
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Literal

ExtractStatus = Literal["extractable_ok", "corrupt_or_encrypted", "scanned_or_empty_pdf", "binary_unscannable"]

MARKDOWN_EXTENSIONS = frozenset({".md", ".markdown"})
PLAIN_TEXT_EXTENSIONS = frozenset({".txt"})
HTML_EXTENSIONS = frozenset({".html", ".htm"})
PDF_EXTENSIONS = frozenset({".pdf"})
DOCX_EXTENSIONS = frozenset({".docx"})
TEXT_EXTRACTABLE_EXTENSIONS = (
    MARKDOWN_EXTENSIONS | PLAIN_TEXT_EXTENSIONS | HTML_EXTENSIONS | PDF_EXTENSIONS | DOCX_EXTENSIONS
)

# A PDF page with fewer selectable non-whitespace characters than this on average is "scanned / empty".
MIN_PDF_CHARS_PER_PAGE = 20

MAX_ZIP_MEMBERS = 2000
MAX_ZIP_UNCOMPRESSED_BYTES = 200 * 1024 * 1024
MAX_SCAN_XML_BYTES = 64 * 1024 * 1024
# Max share of control / replacement characters tolerated in decoded "text" before it is treated as binary.
MAX_CONTROL_RATIO = 0.01

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"  # encrypted OOXML / legacy binary Office
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")


@dataclass
class ExtractResult:
    status: ExtractStatus
    kind: str  # "markdown" | "text" | "html" | "pdf" | "docx" | "binary"
    text: str = ""
    pages: int | None = None
    error: str | None = None
    flags: list[str] = field(default_factory=list)
    scan_text: str = ""
    confirm_required: bool = False  # e.g. DOCX whose embedded media cannot be scanned

    @property
    def ok(self) -> bool:
        return self.status == "extractable_ok"

    @property
    def requires_confirm(self) -> bool:
        return self.confirm_required or self.status in ("scanned_or_empty_pdf", "binary_unscannable")

    @property
    def must_hold(self) -> bool:
        return self.status == "corrupt_or_encrypted"


def _normalize_text(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = unicodedata.normalize("NFC", text)
    return text


def _looks_binary(text: str) -> bool:
    """Heuristic: too many control / replacement / private-use characters => not real text."""
    if not text:
        return False
    bad = 0
    for ch in text:
        o = ord(ch)
        if (o < 32 and ch not in "\t\n\r\f") or o == 0x7F or o == 0xFFFD or 0xE000 <= o <= 0xF8FF:
            bad += 1
    return bad / len(text) > MAX_CONTROL_RATIO


def _decode_text(data: bytes) -> tuple[str | None, str | None]:
    """Decode expected-text bytes deterministically: UTF-8 (BOM ok) -> UTF-16 (BOM) -> GB18030; NUL => fail."""
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = data.decode("utf-16")
        except UnicodeDecodeError:
            return None, "undecodable_utf16"
        return (None, "binary_like_text") if _looks_binary(text) else (text, None)
    if b"\x00" in data:
        return None, "nul_bytes_in_text"
    try:
        text = data.decode("utf-8")
        return (None, "binary_like_text") if _looks_binary(text) else (text, None)
    except UnicodeDecodeError:
        pass
    try:
        text = data.decode("gb18030")
    except UnicodeDecodeError:
        return None, "undecodable_text"
    return (None, "binary_like_text") if _looks_binary(text) else (text, None)


class _HTMLTextExtractor(HTMLParser):
    _SKIP = frozenset({"script", "style", "noscript", "template", "svg", "head"})
    _BLOCK = frozenset(
        {
            "p",
            "div",
            "br",
            "li",
            "ul",
            "ol",
            "tr",
            "table",
            "section",
            "article",
            "header",
            "footer",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "pre",
            "blockquote",
            "title",
        }
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = True
        if t in self._SKIP and t != "head":
            self._skip_depth += 1
        if t in self._BLOCK:
            self._parts.append("\n")
        if t in ("td", "th"):
            self._parts.append("\t")
        # Attribute values that commonly carry secrets/links are still text worth scanning.
        for name, value in attrs:
            if value and name.lower() in ("href", "src", "content", "value", "alt", "title"):
                self._parts.append(f" {value} ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        if t in self._SKIP and t != "head" and self._skip_depth:
            self._skip_depth -= 1
        if t in self._BLOCK:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._skip_depth:
            return
        self._parts.append(data)

    def text(self) -> str:
        raw = "".join(self._parts)
        lines = [" ".join(line.split()) for line in raw.split("\n")]
        out: list[str] = []
        for line in lines:
            if line or (out and out[-1]):
                out.append(line)
        return "\n".join(out).strip()


def _extract_html(data: bytes) -> ExtractResult:
    text, err = _decode_text(data)
    if text is None:
        return ExtractResult(status="corrupt_or_encrypted", kind="html", error=err)
    parser = _HTMLTextExtractor()
    try:
        parser.feed(text)
        parser.close()
    except Exception as exc:  # pragma: no cover - HTMLParser is very lenient
        return ExtractResult(status="corrupt_or_encrypted", kind="html", error=f"html_parse:{type(exc).__name__}")
    return ExtractResult(
        status="extractable_ok",
        kind="html",
        text=_normalize_text(parser.text()),
        scan_text=_normalize_text(text),  # full decoded source: scripts, styles, attributes, comments
    )


def _extract_plain(data: bytes, kind: str) -> ExtractResult:
    text, err = _decode_text(data)
    if text is None:
        return ExtractResult(status="corrupt_or_encrypted", kind=kind, error=err)
    norm = _normalize_text(text)
    return ExtractResult(status="extractable_ok", kind=kind, text=norm, scan_text=norm)


def _extract_pdf(data: bytes) -> ExtractResult:
    if not data.lstrip()[:5].startswith(b"%PDF-"):
        return ExtractResult(status="corrupt_or_encrypted", kind="pdf", error="missing_pdf_header")
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError:  # pragma: no cover - dependency declared in pyproject
        return ExtractResult(status="corrupt_or_encrypted", kind="pdf", error="pypdf_unavailable")
    capture = _LogCapture()
    pdf_logger = logging.getLogger("pypdf")
    pdf_logger.addHandler(capture)
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            reader = PdfReader(io.BytesIO(data), strict=False)
            if reader.is_encrypted:
                # Fail closed: even owner-password-only PDFs are treated as encrypted (cannot guarantee full scan).
                return ExtractResult(status="corrupt_or_encrypted", kind="pdf", error="encrypted_pdf")
            pages = len(reader.pages)
            parts: list[str] = []
            for page in reader.pages:
                parts.append(page.extract_text() or "")
    except PdfReadError as exc:
        return ExtractResult(status="corrupt_or_encrypted", kind="pdf", error=f"pdf_read:{type(exc).__name__}")
    except Exception as exc:
        return ExtractResult(status="corrupt_or_encrypted", kind="pdf", error=f"pdf_parse:{type(exc).__name__}")
    finally:
        pdf_logger.removeHandler(capture)
    if caught or capture.count:
        # Any parser complaint means we cannot vouch the extracted text is complete.
        return ExtractResult(status="corrupt_or_encrypted", kind="pdf", error="pdf_parser_warnings", pages=pages)
    text = _normalize_text("\n\f\n".join(p.strip() for p in parts)).strip()
    visible = sum(1 for ch in text if not ch.isspace() and ch != "\f")
    if pages == 0 or visible < MIN_PDF_CHARS_PER_PAGE * max(pages, 1):
        return ExtractResult(
            status="scanned_or_empty_pdf",
            kind="pdf",
            text=text,
            scan_text=text,
            pages=pages,
            flags=["low_text_density"] if pages else ["no_pages"],
        )
    return ExtractResult(status="extractable_ok", kind="pdf", text=text, scan_text=text, pages=pages)


class _LogCapture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.count = 0

    def emit(self, record: logging.LogRecord) -> None:
        self.count += 1


def _docx_block_texts(doc: object) -> list[str]:
    """Paragraphs and tables (incl. nested) in document body order, plus headers/footers."""
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    def table_text(tbl: Table) -> list[str]:
        rows: list[str] = []
        for row in tbl.rows:
            cells: list[str] = []
            seen: set[int] = set()
            for cell in row.cells:
                if id(cell._tc) in seen:  # merged cells repeat the same element
                    continue
                seen.add(id(cell._tc))
                inner: list[str] = []
                for child in cell._tc.iterchildren():
                    tag = child.tag.rsplit("}", 1)[-1]
                    if tag == "p":
                        inner.append(Paragraph(child, cell).text)
                    elif tag == "tbl":
                        inner.extend(table_text(Table(child, cell)))
                cells.append(" ".join(x for x in inner if x).strip())
            rows.append("\t".join(cells))
        return rows

    def body_text(container: object, element: object) -> list[str]:
        out: list[str] = []
        for child in element.iterchildren():  # type: ignore[attr-defined]
            tag = child.tag.rsplit("}", 1)[-1]
            if tag == "p":
                out.append(Paragraph(child, container).text)  # type: ignore[arg-type]
            elif tag == "tbl":
                out.extend(table_text(Table(child, container)))  # type: ignore[arg-type]
        return out

    blocks = body_text(doc, doc.element.body)  # type: ignore[attr-defined]
    for section in doc.sections:  # type: ignore[attr-defined]
        for part in (section.header, section.footer):
            try:
                if part.is_linked_to_previous:
                    continue
                blocks.extend(body_text(part, part._element))
            except Exception:
                continue
    return blocks


def _extract_docx(data: bytes) -> ExtractResult:
    if data.startswith(_OLE_MAGIC):
        return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="encrypted_or_legacy_ole")
    if not data.startswith(_ZIP_MAGIC):
        return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="not_a_zip")
    xml_parts: list[str] = []
    has_media = False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_MEMBERS:
                return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="zip_too_many_members")
            if sum(i.file_size for i in infos) > MAX_ZIP_UNCOMPRESSED_BYTES:
                return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="zip_uncompressed_too_large")
            names = {i.filename for i in infos}
            if "word/document.xml" not in names:
                return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="missing_document_xml")
            if any(i.flag_bits & 0x1 for i in infos):
                return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="zip_encrypted_member")
            bad = zf.testzip()
            if bad is not None:
                return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="zip_crc_error")
            has_media = any(n.startswith("word/media/") or n.startswith("word/embeddings/") for n in names)
            xml_total = 0
            for info in sorted(infos, key=lambda i: i.filename):
                n = info.filename
                if not (n.startswith("word/") and (n.endswith(".xml") or n.endswith(".rels"))):
                    continue
                xml_total += info.file_size
                if xml_total > MAX_SCAN_XML_BYTES:
                    return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="docx_xml_too_large")
                raw = zf.read(info)
                try:
                    xml_parts.append(f"<!-- {n} -->\n" + raw.decode("utf-8"))
                except UnicodeDecodeError:
                    return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="docx_xml_not_utf8")
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, NotImplementedError) as exc:
        return ExtractResult(status="corrupt_or_encrypted", kind="docx", error=f"zip:{type(exc).__name__}")
    try:
        import docx  # python-docx
    except ImportError:  # pragma: no cover - dependency declared in pyproject
        return ExtractResult(status="corrupt_or_encrypted", kind="docx", error="python_docx_unavailable")
    try:
        document = docx.Document(io.BytesIO(data))
        blocks = _docx_block_texts(document)
    except Exception as exc:
        return ExtractResult(status="corrupt_or_encrypted", kind="docx", error=f"docx_parse:{type(exc).__name__}")
    text = _normalize_text("\n".join(blocks)).strip()
    scan_text = _normalize_text(text + "\n\n" + "\n".join(xml_parts))
    if has_media and not text:
        # Image-only / blank DOCX: like a scanned PDF, its content cannot be scanned -> explicit confirm.
        return ExtractResult(
            status="binary_unscannable",
            kind="docx",
            text="",
            scan_text=scan_text,
            flags=["docx_media_only"],
            confirm_required=True,
        )
    flags = ["embedded_media_unscanned"] if has_media else []
    return ExtractResult(
        status="extractable_ok", kind="docx", text=text, scan_text=scan_text, flags=flags, confirm_required=has_media
    )


def classify_extension(name: str) -> str:
    suffix = Path(name).suffix.lower()
    if suffix in MARKDOWN_EXTENSIONS:
        return "markdown"
    if suffix in PLAIN_TEXT_EXTENSIONS:
        return "text"
    if suffix in HTML_EXTENSIONS:
        return "html"
    if suffix in PDF_EXTENSIONS:
        return "pdf"
    if suffix in DOCX_EXTENSIONS:
        return "docx"
    return "binary"


def extract_bytes(
    data: bytes, name: str, *, extra_text_extensions: frozenset[str] | set[str] = frozenset()
) -> ExtractResult:
    """Extract text from ``data`` whose format is decided by the file name's extension (never by guessing)."""
    suffix = Path(name).suffix.lower()
    kind = classify_extension(name)
    if kind == "markdown":
        return _extract_plain(data, "markdown")
    if kind == "text" or suffix in {s.lower() for s in extra_text_extensions}:
        return _extract_plain(data, "text")
    if kind == "html":
        return _extract_html(data)
    if kind == "pdf":
        return _extract_pdf(data)
    if kind == "docx":
        return _extract_docx(data)
    return ExtractResult(status="binary_unscannable", kind="binary", flags=[f"ext:{suffix or 'none'}"])


def extract_file(path: Path, *, name: str | None = None) -> ExtractResult:
    """Read ``path`` in binary and extract (``name`` overrides the extension source, e.g. display name)."""
    data = Path(path).read_bytes()
    return extract_bytes(data, name or Path(path).name)


__all__ = [
    "ExtractResult",
    "ExtractStatus",
    "MAX_ZIP_MEMBERS",
    "MAX_ZIP_UNCOMPRESSED_BYTES",
    "MIN_PDF_CHARS_PER_PAGE",
    "TEXT_EXTRACTABLE_EXTENSIONS",
    "classify_extension",
    "extract_bytes",
    "extract_file",
]
