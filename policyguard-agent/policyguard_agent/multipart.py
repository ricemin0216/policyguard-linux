"""Minimal multipart/form-data parsing shared by the local API and the contract stub."""

from __future__ import annotations

import re
from collections.abc import Iterator

_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^;]+))')
_NAME_RE = re.compile(r'name="([^"]*)"')
_FILENAME_RE = re.compile(r'filename="([^"]*)"')


def iter_parts(content_type: str, body: bytes) -> Iterator[tuple[str, str | None, bytes]]:
    """Yield (field_name, filename_or_None, data) per part; repeated names are preserved."""
    match = _BOUNDARY_RE.search(content_type or "")
    if not match:
        raise ValueError("missing multipart boundary")
    boundary = (match.group(1) or match.group(2)).strip().encode("utf-8")
    delimiter = b"--" + boundary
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
        headers: dict[str, str] = {}
        for line in head.split(b"\r\n"):
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
        disposition = headers.get("content-disposition", "")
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
