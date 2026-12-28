"""BOM-aware, depth-guarded streaming reader for JSONL and JSON arrays."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Iterator

__all__ = [
    "MAX_JSON_DEPTH",
    "MAX_LINE_BYTES",
    "MAX_STREAM_BYTES",
    "JSONDepthError",
    "JSONStreamLimitError",
    "StreamStats",
    "check_json_depth",
    "iter_jsonl_stream",
    "iter_json_array_stream",
]

MAX_JSON_DEPTH = 64
MAX_LINE_BYTES = 10 * 1024 * 1024
MAX_STREAM_BYTES = 100 * 1024 * 1024
_UTF8_BOM = b"\xef\xbb\xbf"
_DRAIN_CHUNK = 65536


class JSONDepthError(ValueError):
    """Raised when JSON nesting exceeds the safety ceiling."""


class JSONStreamLimitError(ValueError):
    """Raised when total JSON/NDJSON stream exceeds the safety byte cap."""


@dataclass
class StreamStats:
    total_lines: int = 0
    parsed_records: int = 0
    malformed_lines: int = 0
    banner_lines_skipped: int = 0
    oversized_lines_skipped: int = 0
    warnings: list[str] = field(default_factory=list)

    def reject_field(self, name: str) -> None:
        """Count every skipped record, but report each shape error only once."""
        self.malformed_lines += 1
        message = f"Skipped record with invalid {name} type"
        if message not in self.warnings:
            self.warnings.append(message)


def check_json_depth(data: str | bytes, *, max_depth: int = MAX_JSON_DEPTH) -> None:
    """O(n) string-aware bracket-depth pre-scanner run before ``json.loads``."""
    if isinstance(data, bytes):
        openers = data.count(b"{") + data.count(b"[")
        if openers <= max_depth:
            return
        text = data.decode("utf-8", errors="replace")
    else:
        openers = data.count("{") + data.count("[")
        if openers <= max_depth:
            return
        text = data

    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise JSONDepthError(
                    f"JSON nesting depth exceeded maximum allowed ({max_depth})"
                )
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _read_bounded_line(stream: BinaryIO, max_line_bytes: int) -> tuple[bytes, bool]:
    """Read one line up to ``max_line_bytes``; if oversized, drain until newline safely."""
    line = stream.readline(max_line_bytes + 1)
    if not line:
        return b"", False
    if len(line) <= max_line_bytes or line.endswith(b"\n"):
        return line, False
    # Drain remainder of oversized line in bounded chunks up to \n
    while True:
        nxt = stream.readline(_DRAIN_CHUNK)
        if not nxt or nxt.endswith(b"\n"):
            break
    return b"", True


def iter_jsonl_stream(
    stream: BinaryIO,
    stats: StreamStats,
    *,
    max_line_bytes: int = MAX_LINE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_total_bytes: int = MAX_STREAM_BYTES,
) -> Iterator[dict[str, Any]]:
    """Stream JSON objects line-by-line with BOM stripping, banner skipping, and depth guards."""
    first = True
    total_bytes = 0
    while True:
        raw_line, oversized = _read_bounded_line(stream, max_line_bytes)
        if oversized:
            stats.total_lines += 1
            stats.malformed_lines += 1
            stats.oversized_lines_skipped += 1
            stats.warnings.append(f"Skipped oversized JSONL line exceeding {max_line_bytes} bytes")
            continue
        if not raw_line:
            break

        total_bytes += len(raw_line)
        if total_bytes > max_total_bytes:
            raise JSONStreamLimitError(f"JSONL stream exceeded {max_total_bytes} byte limit")

        if first:
            first = False
            if raw_line.startswith(_UTF8_BOM):
                raw_line = raw_line[len(_UTF8_BOM) :]

        stripped = raw_line.strip()
        if not stripped:
            continue

        stats.total_lines += 1
        if not stripped.startswith(b"{"):
            stats.banner_lines_skipped += 1
            continue

        text = stripped.decode("utf-8", errors="replace")
        check_json_depth(text, max_depth=max_depth)
        try:
            obj = json.loads(text)
        except ValueError as exc:
            stats.malformed_lines += 1
            stats.warnings.append(f"Malformed JSONL line: {exc}")
            continue
        if not isinstance(obj, dict):
            stats.malformed_lines += 1
            continue

        stats.parsed_records += 1
        yield obj


def iter_json_array_stream(
    stream: BinaryIO,
    stats: StreamStats,
    *,
    max_item_bytes: int = MAX_LINE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_total_bytes: int = MAX_STREAM_BYTES,
) -> Iterator[dict[str, Any]]:
    """Incrementally parse top-level JSON array items without loading the full array into RAM."""
    total_bytes = 0
    first_chunk = True
    started_array = False
    ended_array = False
    depth = 0
    in_string = False
    escape = False
    capturing_item = False
    item_oversized = False
    item_buf = bytearray()

    while not ended_array:
        chunk = stream.read(_DRAIN_CHUNK)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > max_total_bytes:
            raise JSONStreamLimitError(f"JSON array stream exceeded {max_total_bytes} byte limit")
        if first_chunk:
            first_chunk = False
            if chunk.startswith(_UTF8_BOM):
                chunk = chunk[len(_UTF8_BOM) :]

        for byte in chunk:
            ch = chr(byte)
            if not started_array:
                if ch.isspace():
                    continue
                if ch == "[":
                    started_array = True
                    depth = 1
                    continue
                stats.malformed_lines += 1
                stats.warnings.append("Expected '[' at start of JSON array stream")
                return

            if capturing_item and not item_oversized:
                item_buf.append(byte)
                if len(item_buf) > max_item_bytes:
                    item_oversized = True
                    item_buf.clear()

            if in_string:
                if escape:
                    escape = False
                elif byte == 92:  # '\\'
                    escape = True
                elif byte == 34:  # '"'
                    in_string = False
                continue

            if byte == 34:  # '"'
                in_string = True
                continue

            if byte in (123, 91):  # '{' or '['
                if byte == 123 and depth == 1 and not capturing_item:
                    capturing_item = True
                    item_oversized = False
                    item_buf = bytearray(b"{")
                depth += 1
                if depth > max_depth:
                    raise JSONDepthError(
                        f"JSON array nesting depth exceeded maximum allowed ({max_depth})"
                    )
                continue

            if byte in (125, 93):  # '}' or ']'
                depth -= 1
                if byte == 93 and depth == 0:
                    ended_array = True
                    break
                if byte == 125 and depth == 1 and capturing_item:
                    capturing_item = False
                    stats.total_lines += 1
                    if item_oversized:
                        stats.malformed_lines += 1
                        stats.oversized_lines_skipped += 1
                        stats.warnings.append(
                            f"Skipped oversized JSON array item exceeding {max_item_bytes} bytes"
                        )
                        continue
                    try:
                        obj = json.loads(item_buf.decode("utf-8", errors="replace"))
                    except ValueError as exc:
                        stats.malformed_lines += 1
                        stats.warnings.append(f"Malformed JSON array item: {exc}")
                    else:
                        if isinstance(obj, dict):
                            stats.parsed_records += 1
                            yield obj
                        else:
                            stats.malformed_lines += 1
                    finally:
                        item_buf.clear()
