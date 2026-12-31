"""Streaming multipart parser used by the Agent local API uploads."""

from __future__ import annotations

import io

import pytest

from policyguard_agent.multipart import MultipartStream, parse_multipart_lists


def _build_body(boundary: bytes, parts: list[tuple[bytes, bytes]], *, preamble: bytes = b"",
                epilogue: bytes = b"\r\n") -> bytes:
    chunks = [preamble]
    for head, data in parts:
        chunks.append(b"--" + boundary + b"\r\n" + head + b"\r\n\r\n" + data + b"\r\n")
    chunks.append(b"--" + boundary + b"--" + epilogue)
    return b"".join(chunks)


def test_multipart_stream_spools_files_and_matches_buffered_parser(tmp_path):
    boundary = b"----PgStreamBoundary"
    content_type = f"multipart/form-data; boundary={boundary.decode()}"
    payload = b"PK\x03\x04\r\n--" + boundary[:-1] + b"\r\n--not-boundary\r\n" + bytes(range(256)) * 6
    parts = [
        (b'Content-Disposition: form-data; name="project_name"', "测试项目".encode()),
        (b'Content-Disposition: form-data; name="files"; filename="a.zip"\r\nContent-Type: application/zip', payload),
        (b'Content-Disposition: form-data; name="files"; filename="b.json"', b'{"k": 1}'),
        (b'Content-Disposition: form-data; name="description_file"; filename="notes.md"',
         b"app.py:12 SQL\xe6\xb3\xa8\xe5\x85\xa5\n"),
    ]
    body = _build_body(boundary, parts, preamble=b"ignored preamble\r\n")
    stream = io.BytesIO(body)
    reader = MultipartStream(content_type, stream, len(body), chunk_size=7)
    fields, files = reader.parse(tmp_path)
    assert reader.remaining == 0
    assert stream.tell() == len(body)
    assert fields == {"project_name": "测试项目"}
    assert [(name, path.name) for name, path in files["files"]] == [("a.zip", "part-0.bin"), ("b.json", "part-1.bin")]
    assert files["files"][0][1].read_bytes() == payload
    assert files["files"][1][1].read_bytes() == b'{"k": 1}'
    assert files["description_file"][0][1].read_bytes() == b"app.py:12 SQL\xe6\xb3\xa8\xe5\x85\xa5\n"

    buffered_fields, buffered_files = parse_multipart_lists(content_type, body)
    assert buffered_fields == fields
    assert {name: [(fn, path.read_bytes()) for fn, path in items] for name, items in files.items()} == {
        name: list(items) for name, items in buffered_files.items()
    }


def test_multipart_stream_skips_unnamed_parts_and_handles_multiple_chunk_sizes(tmp_path):
    boundary = b"TinyChunk"
    content_type = "multipart/form-data; boundary=TinyChunk"
    body = _build_body(boundary, [
        (b"Content-Type: text/plain", b"no name attribute"),
        (b'Content-Disposition: form-data; name="empty"', b""),
        (b'Content-Disposition: form-data; name="blob"; filename="x.bin"', b"\r\n--TinyChun\r\n"),
    ])
    for chunk_size in (1, 2, 3, 64 * 1024):
        reader = MultipartStream(content_type, io.BytesIO(body), len(body), chunk_size=chunk_size)
        fields, files = reader.parse(tmp_path)
        assert reader.remaining == 0
        assert fields == {"empty": ""}
        assert files["blob"][0][1].read_bytes() == b"\r\n--TinyChun\r\n"


def test_multipart_stream_rejects_truncated_body_and_oversized_fields(tmp_path):
    boundary = b"B0undary"
    content_type = "multipart/form-data; boundary=B0undary"
    body = _build_body(boundary, [(b'Content-Disposition: form-data; name="a"', b"value")])
    truncated = body[: len(body) - 4]
    reader = MultipartStream(content_type, io.BytesIO(truncated), len(truncated), chunk_size=5)
    with pytest.raises(ValueError, match="truncated"):
        reader.parse(tmp_path)

    big = _build_body(boundary, [(b'Content-Disposition: form-data; name="note"', b"x" * 64)])
    reader = MultipartStream(content_type, io.BytesIO(big), len(big), chunk_size=8)
    with pytest.raises(ValueError, match="field too large"):
        reader.parse(tmp_path, max_field_bytes=16)

    with pytest.raises(ValueError, match="missing multipart boundary"):
        MultipartStream("multipart/form-data", io.BytesIO(b""), 0)

    empty = MultipartStream(content_type, io.BytesIO(b"no delimiter here"), 17)
    fields, files = empty.parse(tmp_path)
    assert fields == {} and files == {}
    assert empty.remaining == 0
