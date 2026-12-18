"""Store original ZIPs without flattening or discarding source directories."""

from pathlib import Path, PurePosixPath
import stat
from typing import Any
import zipfile
import zlib

from policyguard_engine.type_aliases import JsonDict

from policyguard_engine.core.code_workflow import MAX_UNPACKED
from policyguard_engine.models.integration import IntegrationError


def safe_member(name: str) -> str:
    path = PurePosixPath(name)
    if (not name or "\\" in name or "\x00" in name or ":" in name or path.is_absolute()
            or any(part in {"", ".", ".."} for part in name.rstrip('/').split('/'))):
        raise IntegrationError(400, "unsafe source path")
    return path.as_posix()


def validate_zip(path: Path) -> JsonDict:
    index: JsonDict = {}
    seen: set[str] = set()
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


def commit_project(store: Any, external_id: str, temporary: Path, revision: str) -> None:
    index = validate_zip(temporary)
    folder = store.root / 'sources' / revision
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / 'source.zip'
    # Content addressed snapshots are immutable; different project IDs can share bytes.
    if not archive.exists():
        temporary.replace(archive)
    store.register_project(external_id, revision, archive, index)
