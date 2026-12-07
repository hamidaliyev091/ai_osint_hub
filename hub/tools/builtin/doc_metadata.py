"""SSRF-safe & XXE/decompression-safe PDF and OOXML metadata extractor."""

from __future__ import annotations

import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import Any

from hub.models import ErrorCode, ScopeConfig
from hub.security.policy import url_in_scope
from hub.tools.builtin import BuiltinOutput
from hub.tools.builtin._http import fetch_safe, make_client

__all__ = [
    "collect",
    "extract_document_metadata",
    "MAX_DOC_DOWNLOAD_BYTES",
    "MAX_DOC_UNCOMPRESSED_BYTES",
    "MAX_DOC_COMPRESSION_RATIO",
    "MAX_DOC_ZIP_MEMBERS",
]

MAX_DOC_DOWNLOAD_BYTES = 15 * 1024 * 1024
MAX_DOC_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
MAX_DOC_COMPRESSION_RATIO = 50.0
MAX_DOC_ZIP_MEMBERS = 250
_CHUNK_BYTES = 64 * 1024

_XXE_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\([A-Za-z0-9._-]+)(?:\\[^\s\"'<>]*)?")
_UNIX_PATH_RE = re.compile(r"/(?:Users|home)/([A-Za-z0-9._-]+)(?:/[^\s\"'<>]*)?")


def _check_safe_xml(raw: bytes) -> ET.Element:
    if _XXE_RE.search(raw):
        raise ValueError("XXE / DOCTYPE or ENTITY declarations are forbidden in document XML")
    return ET.fromstring(raw.decode("utf-8", errors="replace"))  # nosec B314 - DOCTYPE/ENTITY blocked above


def _scan_text_indicators(text: str, *, out: dict[str, Any]) -> None:
    emails: set[str] = set(out.setdefault("emails", []))
    urls: set[str] = set(out.setdefault("urls", []))
    usernames: set[str] = set(out.setdefault("usernames", []))
    paths: set[str] = set(out.setdefault("internal_paths", []))

    for m in _EMAIL_RE.finditer(text or ""):
        emails.add(m.group(0).lower())
    for m in _URL_RE.finditer(text or ""):
        urls.add(m.group(0).rstrip(".,;)"))
    for m in _WIN_PATH_RE.finditer(text or ""):
        paths.add(m.group(0)[:200])
        if m.group(1) and m.group(1).lower() not in {"public", "default", "all users"}:
            usernames.add(m.group(1))
    for m in _UNIX_PATH_RE.finditer(text or ""):
        paths.add(m.group(0)[:200])
        if m.group(1) and m.group(1).lower() not in {"shared"}:
            usernames.add(m.group(1))

    out["emails"] = sorted(emails)[:50]
    out["urls"] = sorted(urls)[:50]
    out["usernames"] = sorted(usernames)[:30]
    out["internal_paths"] = sorted(paths)[:30]


def _parse_ooxml(raw: bytes, meta: dict[str, Any]) -> None:
    with zipfile.ZipFile(io.BytesIO(raw), mode="r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_DOC_ZIP_MEMBERS:
            raise ValueError(
                f"OOXML member count ({len(infos)}) exceeds limit ({MAX_DOC_ZIP_MEMBERS})"
            )

        total_declared = 0
        total_actual = 0
        target_xmls: dict[str, bytes] = {}
        wanted_xml = {
            "docprops/core.xml",
            "docprops/app.xml",
            "word/document.xml",
            "xl/sharedstrings.xml",
        }

        for info in infos:
            name = info.filename
            if not name or "\\" in name or name.startswith("/") or ".." in name.split("/"):
                raise ValueError(f"Unsafe OOXML member path: {name!r}")
            if info.file_size < 0:
                raise ValueError(f"Negative OOXML file size: {name!r}")
            total_declared += info.file_size
            if total_declared > MAX_DOC_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"OOXML declared uncompressed size exceeds {MAX_DOC_UNCOMPRESSED_BYTES} bytes"
                )
            if info.compress_size == 0 and info.file_size > 0:
                raise ValueError(f"Suspicious zero compressed size in OOXML: {name!r}")
            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_DOC_COMPRESSION_RATIO:
                raise ValueError(
                    f"OOXML compression ratio exceeds {MAX_DOC_COMPRESSION_RATIO} for {name!r}"
                )

            lower_name = name.lower()
            should_keep = lower_name in wanted_xml or (
                lower_name.startswith("ppt/slides/slide") and lower_name.endswith(".xml")
            )
            chunks: list[bytes] = []
            entry_actual = 0
            with zf.open(info, mode="r") as fh:
                while True:
                    chunk = fh.read(_CHUNK_BYTES)
                    if not chunk:
                        break
                    entry_actual += len(chunk)
                    total_actual += len(chunk)
                    if total_actual > MAX_DOC_UNCOMPRESSED_BYTES:
                        raise ValueError(
                            f"OOXML streamed uncompressed bytes exceed {MAX_DOC_UNCOMPRESSED_BYTES} bytes"
                        )
                    if info.compress_size > 0 and (entry_actual / info.compress_size) > MAX_DOC_COMPRESSION_RATIO:
                        raise ValueError(
                            f"OOXML streamed compression ratio exceeds {MAX_DOC_COMPRESSION_RATIO} for {name!r}"
                        )
                    if should_keep:
                        chunks.append(chunk)
            if should_keep:
                target_xmls[lower_name] = b"".join(chunks)

        authors: set[str] = set()
        orgs: set[str] = set()
        software: set[str] = set()
        timestamps: list[str] = []

        core_bytes = target_xmls.get("docprops/core.xml")
        if core_bytes:
            root = _check_safe_xml(core_bytes)
            for elem in root.iter():
                tag = elem.tag.split("}", 1)[-1].lower()
                val = (elem.text or "").strip()
                if not val:
                    continue
                if tag in {"creator", "lastmodifiedby"}:
                    authors.add(val[:120])
                elif tag in {"created", "modified"}:
                    timestamps.append(f"{tag}:{val[:64]}")
                _scan_text_indicators(val, out=meta)

        app_bytes = target_xmls.get("docprops/app.xml")
        if app_bytes:
            root = _check_safe_xml(app_bytes)
            for elem in root.iter():
                tag = elem.tag.split("}", 1)[-1].lower()
                val = (elem.text or "").strip()
                if not val:
                    continue
                if tag == "company":
                    orgs.add(val[:120])
                elif tag in {"application", "appversion"}:
                    software.add(val[:120])
                _scan_text_indicators(val, out=meta)

        for name, xml_bytes in target_xmls.items():
            if name in {"docprops/core.xml", "docprops/app.xml"}:
                continue
            root = _check_safe_xml(xml_bytes)
            joined = " ".join((t or "").strip() for t in root.itertext() if t and t.strip())
            _scan_text_indicators(joined, out=meta)

        meta["authors"] = sorted(authors)
        meta["organizations"] = sorted(orgs)
        meta["software"] = sorted(software)
        meta["timestamps"] = timestamps[:10]


def _check_pdf_streams_bounded(reader: Any) -> None:
    """Verify PDF FlateDecode / indirect streams fit safely inside MAX_DOC_UNCOMPRESSED_BYTES."""
    from pypdf.generic import IndirectObject

    total_decoded = 0
    seen_ids: set[tuple[int, int]] = set()
    xref = getattr(reader, "xref", None) or {}
    for gen, obj_map in xref.items():
        if not isinstance(obj_map, dict):
            continue
        for obj_num in obj_map:
            key = (int(obj_num), int(gen))
            if key in seen_ids:
                continue
            seen_ids.add(key)
            try:
                obj = reader.get_object(IndirectObject(int(obj_num), int(gen), reader))
            except Exception:  # noqa: BLE001
                continue
            raw_stream = getattr(obj, "_data", None)
            if not isinstance(raw_stream, (bytes, bytearray)):
                continue
            filt = str(obj.get("/Filter") or "") if hasattr(obj, "get") else ""
            if "FlateDecode" in filt:
                decomp = zlib.decompressobj()
                idx = 0
                raw_bytes = bytes(raw_stream)
                while idx < len(raw_bytes):
                    remaining = (MAX_DOC_UNCOMPRESSED_BYTES - total_decoded) + 1
                    chunk = decomp.decompress(raw_bytes[idx : idx + _CHUNK_BYTES], max_length=remaining)
                    total_decoded += len(chunk)
                    if total_decoded > MAX_DOC_UNCOMPRESSED_BYTES or decomp.unconsumed_tail:
                        raise ValueError(
                            f"PDF uncompressed stream size exceeds {MAX_DOC_UNCOMPRESSED_BYTES} bytes"
                        )
                    idx += _CHUNK_BYTES
                tail = decomp.flush(max_length=(MAX_DOC_UNCOMPRESSED_BYTES - total_decoded) + 1)
                total_decoded += len(tail)
                if total_decoded > MAX_DOC_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"PDF uncompressed stream size exceeds {MAX_DOC_UNCOMPRESSED_BYTES} bytes"
                    )
            else:
                total_decoded += len(raw_stream)
                if total_decoded > MAX_DOC_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"PDF stream bytes exceed {MAX_DOC_UNCOMPRESSED_BYTES} bytes"
                    )


def _parse_pdf(raw: bytes, meta: dict[str, Any]) -> None:
    if len(raw) > MAX_DOC_UNCOMPRESSED_BYTES:
        raise ValueError(f"PDF raw bytes exceed {MAX_DOC_UNCOMPRESSED_BYTES}")
    from contextlib import nullcontext
    import pypdf
    from pypdf import PdfReader
    from pypdf.errors import LimitReachedError, PdfReadError

    cfg_ctx: Any = nullcontext()
    if hasattr(pypdf, "Configuration") and hasattr(pypdf, "apply_configuration"):
        cfg = pypdf.Configuration(
            maximum_declared_stream_length=MAX_DOC_UNCOMPRESSED_BYTES,
            array_based_stream_maximum_output_length=MAX_DOC_UNCOMPRESSED_BYTES,
            zlib_maximum_output_length=MAX_DOC_UNCOMPRESSED_BYTES,
            lzw_maximum_output_length=MAX_DOC_UNCOMPRESSED_BYTES,
            jbig2_maximum_output_length=MAX_DOC_UNCOMPRESSED_BYTES,
            run_length_maximum_output_length=MAX_DOC_UNCOMPRESSED_BYTES,
            brotli_maximum_output_length=MAX_DOC_UNCOMPRESSED_BYTES,
            image_maximum_buffer_size=MAX_DOC_UNCOMPRESSED_BYTES,
            stream_decoding_work_maximum_length=MAX_DOC_UNCOMPRESSED_BYTES,
            embedded_files_maximum_output_length=MAX_DOC_UNCOMPRESSED_BYTES,
        )
        cfg_ctx = pypdf.apply_configuration(cfg)

    try:
        with cfg_ctx:
            reader = PdfReader(io.BytesIO(raw), strict=False)
            _check_pdf_streams_bounded(reader)

            info = reader.metadata or {}
            authors: set[str] = set()
            orgs: set[str] = set()
            software: set[str] = set()
            timestamps: list[str] = []

            for key, bucket in (("/Author", authors), ("/Creator", software), ("/Producer", software), ("/Company", orgs)):
                val = str(info.get(key) or "").strip()
                if val:
                    bucket.add(val[:120])
                    _scan_text_indicators(val, out=meta)

            for key in ("/CreationDate", "/ModDate"):
                val = str(info.get(key) or "").strip()
                if val:
                    timestamps.append(f"{key.lstrip('/')}:{val[:64]}")

            total_text_bytes = 0
            for page in list(reader.pages)[:25]:
                txt = page.extract_text() or ""
                total_text_bytes += len(txt.encode("utf-8", errors="replace"))
                if total_text_bytes > MAX_DOC_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"PDF extracted text exceeds {MAX_DOC_UNCOMPRESSED_BYTES} bytes"
                    )
                _scan_text_indicators(txt, out=meta)
    except (LimitReachedError, PdfReadError) as exc:
        raise ValueError(
            f"PDF decompression limit exceeded ({MAX_DOC_UNCOMPRESSED_BYTES} bytes): {exc}"
        ) from exc

    meta["authors"] = sorted(authors)
    meta["organizations"] = sorted(orgs)
    meta["software"] = sorted(software)
    meta["timestamps"] = timestamps[:10]


def extract_document_metadata(raw: bytes, *, source: str = "") -> dict[str, Any]:
    """Parse PDF or OOXML metadata/text safely within 25 MiB uncompressed & XXE bounds."""
    if len(raw) > MAX_DOC_DOWNLOAD_BYTES:
        raise ValueError(f"Document size ({len(raw)} bytes) exceeds {MAX_DOC_DOWNLOAD_BYTES}")
    sha256 = hashlib.sha256(raw).hexdigest()
    meta: dict[str, Any] = {
        "source": source,
        "upstream_origin": "doc_metadata",
        "sha256": sha256,
        "size_bytes": len(raw),
        "format": "unknown",
        "authors": [],
        "organizations": [],
        "software": [],
        "timestamps": [],
        "emails": [],
        "urls": [],
        "usernames": [],
        "internal_paths": [],
    }
    if raw.startswith(b"%PDF-"):
        meta["format"] = "pdf"
        _parse_pdf(raw, meta)
    elif raw.startswith(b"PK\x03\x04"):
        meta["format"] = "ooxml"
        _parse_ooxml(raw, meta)
    else:
        raise ValueError("Unsupported document magic bytes (expected PDF or OOXML ZIP)")
    return meta


async def collect(
    params: dict[str, Any],
    *,
    timeout_sec: int = 30,
    scope: ScopeConfig | None = None,
) -> BuiltinOutput:
    url = str((params or {}).get("url") or "").strip()
    file_path = str((params or {}).get("file_path") or "").strip()

    if file_path and not url:
        src = Path(file_path).expanduser()
        if not src.is_file():
            return BuiltinOutput(
                exit_code=1,
                error_code=ErrorCode.SPAWN_ERROR,
                error_message=f"doc_metadata: file not found: {src}",
            )
        if src.stat().st_size > MAX_DOC_DOWNLOAD_BYTES:
            return BuiltinOutput(
                exit_code=1,
                error_code=ErrorCode.SPAWN_ERROR,
                error_message=f"doc_metadata: file exceeds {MAX_DOC_DOWNLOAD_BYTES} byte limit",
            )
        raw = src.read_bytes()
        source_label = str(src)
    elif url:
        ok, reason = url_in_scope(url, scope, enforce_allowlist=False)
        if not ok:
            return BuiltinOutput(
                exit_code=-1,
                stderr=reason,
                error_code=ErrorCode.SCOPE_BLOCKED,
                error_message=reason,
            )
        async with make_client(timeout_sec=timeout_sec, scope=scope) as client:
            res = await fetch_safe(
                client,
                url,
                scope=scope,
                enforce_allowlist=False,
                max_bytes=MAX_DOC_DOWNLOAD_BYTES + 1,
            )
        if not res.ok:
            code = res.error_code or ErrorCode.SPAWN_ERROR
            return BuiltinOutput(
                exit_code=-1 if code in {ErrorCode.TIMEOUT, ErrorCode.SCOPE_BLOCKED} else 1,
                stderr=res.error,
                error_code=code,
                error_message=res.error,
            )
        if len(res.body) > MAX_DOC_DOWNLOAD_BYTES or res.truncated:
            return BuiltinOutput(
                exit_code=1,
                error_code=ErrorCode.SPAWN_ERROR,
                error_message=f"doc_metadata: remote document exceeds {MAX_DOC_DOWNLOAD_BYTES} bytes",
            )
        raw = res.body
        source_label = res.url or url
    else:
        return BuiltinOutput(
            exit_code=1,
            error_code=ErrorCode.SPAWN_ERROR,
            error_message="doc_metadata: either url or file_path is required",
        )

    try:
        meta = extract_document_metadata(raw, source=source_label)
    except ValueError as exc:
        return BuiltinOutput(
            exit_code=1,
            stderr=str(exc),
            error_code=ErrorCode.SPAWN_ERROR,
            error_message=f"doc_metadata rejected document: {exc}",
        )

    return BuiltinOutput(stdout=json.dumps(meta, sort_keys=True), exit_code=0)
