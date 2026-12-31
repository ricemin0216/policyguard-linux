"""Minimal multipart/form-data parsing shared by the local API and the contract stub."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO, Protocol

_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^;]+))')
_NAME_RE = re.compile(r'name="([^"]*)"')
_FILENAME_RE = re.compile(r'filename="([^"]*)"')


def _boundary(content_type: str) -> bytes:
    match = _BOUNDARY_RE.search(content_type or "")
    if not match:
        raise ValueError("missing multipart boundary")
    return (match.group(1) or match.group(2)).strip().encode("utf-8")


def _headers(block: bytes) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in block.split(b"\r\n"):
        if b":" in line:
            key, value = line.split(b":", 1)
            headers[key.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
    return headers


def iter_parts(content_type: str, body: bytes) -> Iterator[tuple[str, str | None, bytes]]:
    """Yield (field_name, filename_or_None, data) per part; repeated names are preserved."""
    delimiter = b"--" + _boundary(content_type)
    for part in body.split(delimiter):
        if not part or part.strip() in (b"", b"--"):
            continue
        if part.startswith(b"\r\n"):
            part = part[2:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        if part.endswith(b"--"):
            part = part[:-2]
        if b"\r\n\r\n" not in part:
            continue
        head, data = part.split(b"\r\n\r\n", 1)
        disposition = _headers(head).get("content-disposition", "")
        name = _NAME_RE.search(disposition)
        filename = _FILENAME_RE.search(disposition)
        if not name:
            continue
        yield name.group(1), (filename.group(1) if filename else None), data


def parse_multipart(content_type: str, body: bytes) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
    """Parse form fields and single-value file fields (last occurrence wins)."""
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, bytes]] = {}
    for name, filename, data in iter_parts(content_type, body):
        if filename is not None:
            files[name] = (filename, data)
        else:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files


def parse_multipart_lists(content_type: str, body: bytes) -> tuple[dict[str, str], dict[str, list[tuple[str, bytes]]]]:
    """Like ``parse_multipart`` but keeps repeated file fields as lists."""
    fields: dict[str, str] = {}
    files: dict[str, list[tuple[str, bytes]]] = {}
    for name, filename, data in iter_parts(content_type, body):
        if filename is not None:
            files.setdefault(name, []).append((filename, data))
        else:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files


class _Readable(Protocol):
    def read(self, size: int = ..., /) -> bytes: ...


class MultipartStream:
    """Incremental multipart/form-data reader that spools file parts to disk.

    ``parse`` never holds the whole request body in memory: file parts are written to
    ``tmp_dir/part-N.bin`` while scanning for the next boundary and text fields are
    capped by ``max_field_bytes``. ``remaining`` reports how many declared body bytes
    have not been read from the stream yet (0 after a successful parse drains the
    epilogue), so callers can drain or close keep-alive connections on errors.
    """

    def __init__(self, content_type: str, stream: _Readable, length: int,
                 *, chunk_size: int = 64 * 1024) -> None:
        self._delimiter = b"--" + _boundary(content_type)
        self._stream = stream
        self._chunk_size = max(1, chunk_size)
        self.remaining = length
        self._buffer = bytearray()

    def _fill(self, need: int) -> bool:
        while len(self._buffer) < need and self.remaining > 0:
            data = self._stream.read(min(self._chunk_size, self.remaining))
            if not data:
                raise ValueError("multipart request body is truncated")
            self.remaining -= len(data)
            self._buffer.extend(data)
        return len(self._buffer) >= need

    def _drain(self) -> None:
        self._buffer.clear()
        while self.remaining > 0:
            data = self._stream.read(min(self._chunk_size, self.remaining))
            if not data:
                raise ValueError("multipart request body is truncated")
            self.remaining -= len(data)

    def _seek_first(self) -> bool:
        keep = len(self._delimiter) - 1
        while True:
            index = self._buffer.find(self._delimiter)
            if index >= 0:
                del self._buffer[:index + len(self._delimiter)]
                return True
            if len(self._buffer) > keep:
                del self._buffer[:len(self._buffer) - keep]
            if self.remaining <= 0:
                return False
            self._fill(len(self._buffer) + 1)

    def _read_headers(self, limit: int) -> bytes:
        while True:
            index = self._buffer.find(b"\r\n\r\n")
            if index >= 0:
                block = bytes(self._buffer[:index])
                del self._buffer[:index + 4]
                return block
            if len(self._buffer) > limit + 4:
                raise ValueError("multipart part headers too large")
            if self.remaining <= 0:
                raise ValueError("multipart request body is truncated")
            self._fill(len(self._buffer) + 1)

    def _next_delimiter_line(self) -> bool:
        """Consume the bytes after a boundary; return False on the closing ``--``."""
        while True:
            if not self._fill(1):
                raise ValueError("multipart request body is truncated")
            if self._buffer[0] in (0x20, 0x09):
                del self._buffer[:1]
                continue
            break
        if not self._fill(2):
            raise ValueError("multipart request body is truncated")
        lead = bytes(self._buffer[:2])
        if lead == b"--":
            return False
        if lead != b"\r\n":
            raise ValueError("invalid multipart boundary line")
        del self._buffer[:2]
        return True

    @staticmethod
    def _store(output: BinaryIO | None, field: bytearray | None, payload: bytes,
               max_field_bytes: int) -> None:
        if not payload:
            return
        if output is not None:
            output.write(payload)
        elif field is not None:
            if len(field) + len(payload) > max_field_bytes:
                raise ValueError("multipart form field too large")
            field.extend(payload)

    def parse(self, tmp_dir: Path, *, max_field_bytes: int = 2 * 1024 * 1024,
              max_header_bytes: int = 16 * 1024) -> tuple[dict[str, str], dict[str, list[tuple[str, Path]]]]:
        fields: dict[str, str] = {}
        files: dict[str, list[tuple[str, Path]]] = {}
        if not self._seek_first():
            self._drain()
            return fields, files
        end_marker = b"\r\n" + self._delimiter
        keep = len(end_marker) - 1
        part_index = 0
        while self._next_delimiter_line():
            headers = _headers(self._read_headers(max_header_bytes))
            disposition = headers.get("content-disposition", "")
            name_match = _NAME_RE.search(disposition)
            filename_match = _FILENAME_RE.search(disposition)
            name = name_match.group(1) if name_match else None
            filename = filename_match.group(1) if filename_match else None
            output: BinaryIO | None = None
            field: bytearray | None = None
            path: Path | None = None
            if name is not None:
                if filename is not None:
                    path = tmp_dir / f"part-{part_index}.bin"
                    part_index += 1
                    output = path.open("wb")
                else:
                    field = bytearray()
            try:
                while True:
                    found = self._buffer.find(end_marker)
                    if found >= 0:
                        payload = bytes(self._buffer[:found])
                        del self._buffer[:found + len(end_marker)]
                        self._store(output, field, payload, max_field_bytes)
                        break
                    safe = len(self._buffer) - keep
                    if safe > 0:
                        payload = bytes(self._buffer[:safe])
                        del self._buffer[:safe]
                        self._store(output, field, payload, max_field_bytes)
                    if self.remaining <= 0:
                        raise ValueError("multipart request body is truncated")
                    self._fill(len(self._buffer) + 1)
            finally:
                if output is not None:
                    output.close()
            if name is not None:
                if path is not None:
                    files.setdefault(name, []).append((filename or "", path))
                elif field is not None:
                    fields[name] = field.decode("utf-8", "replace")
        self._drain()
        return fields, files
