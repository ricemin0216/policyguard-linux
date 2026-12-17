"""Store original ZIPs without flattening or discarding source directories."""

import hashlib
from pathlib import Path, PurePosixPath
import stat
import uuid
import zipfile
import zlib

from app.core.code_workflow import MAX_UNPACKED, MAX_UPLOAD
from app.models.integration import IntegrationError


def safe_member(name: str) -> str:
    path = PurePosixPath(name)
    if (not name or "\\" in name or "\x00" in name or ":" in name or path.is_absolute()
            or any(part in {"", ".", ".."} for part in name.rstrip('/').split('/'))):
        raise IntegrationError(400, "unsafe source path")
    return path.as_posix()


def validate_zip(path: Path):
    index = {}
    seen = set()
    total = 0
    try:
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                name = safe_member(member.filename)
                if stat.S_ISLNK(member.external_attr >> 16) or member.flag_bits & 1:
                    raise IntegrationError(400, "encrypted files and symlinks are not allowed")
                if member.is_dir():
                    continue
                if name.casefold() in seen:
                    raise IntegrationError(400, "duplicate or case-conflicting source path")
                seen.add(name.casefold())
                if member.file_size + total > MAX_UNPACKED:
                    raise IntegrationError(413, "unpacked source exceeds size limit")
                size = 0
                with archive.open(member) as stream:
                    while chunk := stream.read(65536):
                        size += len(chunk)
                        total += len(chunk)
                        if total > MAX_UNPACKED:
                            raise IntegrationError(413, "unpacked source exceeds size limit")
                index[name] = {"member": member.filename, "size": size}
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, UnicodeError, zlib.error) as exc:
        raise IntegrationError(400, "invalid or damaged source zip") from exc
    if not index or not total:
        raise IntegrationError(400, "empty source zip")
    return index


async def upload_project(store, upload, external_id):
    if not isinstance(external_id, str) or not external_id.strip():
        raise IntegrationError(400, "externalProjectId is required")
    if not upload.filename or not upload.filename.lower().endswith('.zip'):
        raise IntegrationError(400, "only source zip is accepted")
    staging_root = store.root / 'uploads'
    staging_root.mkdir(exist_ok=True)
    temporary = staging_root / (uuid.uuid4().hex + '.tmp')
    digest = hashlib.sha256()
    size = 0
    try:
        with temporary.open('wb') as stream:
            while content := await upload.read(65536):
                size += len(content)
                if size > MAX_UPLOAD:
                    raise IntegrationError(413, "source zip exceeds size limit")
                digest.update(content)
                stream.write(content)
        # Validation and registration happen off the server event loop.
        from starlette.concurrency import run_in_threadpool
        await run_in_threadpool(commit_project, store, external_id, temporary, digest.hexdigest())
    finally:
        temporary.unlink(missing_ok=True)


def commit_project(store, external_id, temporary, revision):
    index = validate_zip(temporary)
    folder = store.root / 'sources' / revision
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / 'source.zip'
    # Content addressed snapshots are immutable; different project IDs can share bytes.
    if not archive.exists():
        temporary.replace(archive)
    store.register_project(external_id, revision, archive, index)
