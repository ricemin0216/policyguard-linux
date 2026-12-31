"""In-process PolicyGuard engine backend: same six methods as PolicyGuardClient, no HTTP.

The vendored ``policyguard_engine`` package performs source snapshot validation, defect
normalisation, policy generation, validation, rendering and packaging inside the agent
process. Remote mode (``engine=remote``) keeps using the PolicyGuard integration API.
"""

from __future__ import annotations

import hashlib
import logging
import shutil
import threading
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

from policyguard_engine import ENGINE_VERSION
from policyguard_engine.core import integration_batch as batch
from policyguard_engine.core.integration_projects import commit_project
from policyguard_engine.core.integration_results import execute_task
from policyguard_engine.core.integration_store import Store
from policyguard_engine.models.integration import IntegrationError
from policyguard_engine.scanning import discover_core

from .errors import PolicyGuardError
from .package import augment_package_zip
from .type_aliases import JsonDict

if TYPE_CHECKING:
    from .config import AgentConfig

logger = logging.getLogger(__name__)


def _translate(exc: IntegrationError) -> PolicyGuardError:
    body = {"status": exc.status} if exc.status else None
    return PolicyGuardError(exc.http_status, exc.message, body)


class LocalEngineClient:
    """Run PolicyGuard 0.5.7 generation locally; drop-in replacement for PolicyGuardClient."""

    def __init__(self, config: "AgentConfig") -> None:
        self.config = config
        self.root = Path(config.engine_data_dir).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.store = Store(self.root)
        self.store.recover()
        self._lock = threading.Lock()

    def close(self) -> None:
        pass

    def __enter__(self) -> "LocalEngineClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ API
    def health(self) -> JsonDict:
        core = discover_core()
        return {
            "alive": True,
            "baseUrl": "local://engine",
            "probeStatus": 200,
            "engine": "local",
            "engineVersion": ENGINE_VERSION,
            "semgrepCore": str(core) if core else None,
        }

    def upload_project(self, project_id: str, zip_path: str | Path) -> JsonDict:
        if not isinstance(project_id, str) or not project_id.strip():
            raise PolicyGuardError(400, "externalProjectId is required")
        source = Path(zip_path)
        if not source.is_file():
            raise FileNotFoundError(f"source ZIP not found: {source}")
        digest = hashlib.sha256()
        with source.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        revision = digest.hexdigest()
        uploads = self.root / "uploads"
        uploads.mkdir(parents=True, exist_ok=True)
        temporary = uploads / f"{uuid.uuid4().hex}.tmp"
        try:
            shutil.copyfile(source, temporary)
            with self._lock:
                commit_project(self.store, project_id, temporary, revision)
        except IntegrationError as exc:
            raise _translate(exc) from exc
        finally:
            temporary.unlink(missing_ok=True)
        return {"projectId": project_id}

    def create_task(self, project_id: str, defect_payload: JsonDict) -> JsonDict:
        try:
            with self._lock:
                task_id = self.store.create_task(project_id, defect_payload)
        except IntegrationError as exc:
            raise _translate(exc) from exc
        threading.Thread(target=self._drain, name="pg-local-worker", daemon=True).start()
        return {"taskId": task_id, "status": "PENDING"}

    def task_status(self, task_id: str) -> JsonDict:
        try:
            result: JsonDict = self.store.status(task_id)
            return result
        except IntegrationError as exc:
            raise _translate(exc) from exc

    def task_progress(self, task_id: str) -> JsonDict:
        try:
            result: JsonDict = self.store.task_progress(task_id)
            return result
        except IntegrationError as exc:
            raise _translate(exc) from exc

    def project_progress(self, project_id: str) -> JsonDict:
        try:
            result: JsonDict = self.store.project_progress(project_id)
            return result
        except IntegrationError as exc:
            raise _translate(exc) from exc

    def download_package(self, task_id: str, dest_path: str | Path) -> Path:
        try:
            source = self.store.package(task_id)
        except IntegrationError as exc:
            raise _translate(exc) from exc
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        shutil.copyfile(source, tmp)
        tmp.replace(dest)
        augment_package_zip(dest)
        return dest

    def cancel_task(self, task_id: str) -> JsonDict:
        try:
            self.store.cancel(task_id)
        except IntegrationError as exc:
            raise _translate(exc) from exc
        return {"taskId": task_id, "status": "CANCELED"}

    def v2_upload_project(self, project_id: str, zip_path: str | Path) -> JsonDict:
        source = Path(zip_path)
        if not source.is_file():
            raise FileNotFoundError(f"source ZIP not found: {source}")
        if not isinstance(project_id, str) or not project_id.strip():
            raise PolicyGuardError(400, "externalProjectId is required")
        uploads = self.root / "uploads"
        uploads.mkdir(parents=True, exist_ok=True)
        temporary = uploads / f"{uuid.uuid4().hex}.tmp"
        digest = hashlib.sha256()
        try:
            with source.open("rb") as reader, temporary.open("wb") as writer:
                for chunk in iter(lambda: reader.read(1024 * 1024), b""):
                    digest.update(chunk)
                    writer.write(chunk)
            with self._lock:
                return batch.commit_archive(self.store, project_id, temporary, digest.hexdigest())
        except batch.V2Error as exc:
            raise PolicyGuardError(exc.http_status, exc.message) from exc
        except IntegrationError as exc:
            raise _translate(exc) from exc
        finally:
            temporary.unlink(missing_ok=True)

    def v2_upload_verification_package(self, project_id: str, archive_id: str,
                                       zip_path: str | Path) -> JsonDict:
        source = Path(zip_path)
        if not source.is_file():
            raise FileNotFoundError(f"evidence zip not found: {source}")
        uploads = self.root / "uploads"
        uploads.mkdir(parents=True, exist_ok=True)
        temporary = uploads / f"{uuid.uuid4().hex}.tmp"
        digest = hashlib.sha256()
        try:
            with source.open("rb") as reader, temporary.open("wb") as writer:
                for chunk in iter(lambda: reader.read(1024 * 1024), b""):
                    digest.update(chunk)
                    writer.write(chunk)
            with self._lock:
                return batch.register_verification_package(self.store, project_id, archive_id,
                                                           temporary, digest.hexdigest())
        except batch.V2Error as exc:
            raise PolicyGuardError(exc.http_status, exc.message) from exc
        except IntegrationError as exc:
            raise _translate(exc) from exc
        finally:
            temporary.unlink(missing_ok=True)

    def v2_create_batch(self, project_id: str, payload: JsonDict, idempotency_key: str) -> JsonDict:
        try:
            with self._lock:
                _status, body = batch.create_batch(self.store, project_id, payload, idempotency_key)
        except batch.V2Error as exc:
            raise PolicyGuardError(exc.http_status, exc.message) from exc
        threading.Thread(target=self._drain, name="pg-local-worker", daemon=True).start()
        return body

    def v2_batch_status(self, task_id: str) -> JsonDict:
        try:
            result: JsonDict = batch.batch_status(self.store, task_id)
            return result
        except batch.V2Error as exc:
            raise PolicyGuardError(exc.http_status, exc.message) from exc

    def v2_batch_package(self, task_id: str, dest_path: str | Path) -> Path:
        try:
            source = batch.batch_package(self.store, task_id)
        except batch.V2Error as exc:
            raise PolicyGuardError(exc.http_status, exc.message) from exc
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        shutil.copyfile(source, tmp)
        tmp.replace(dest)
        return dest

    def v2_cancel_batch(self, task_id: str) -> JsonDict:
        try:
            _code, body = batch.cancel_batch(self.store, task_id)
        except batch.V2Error as exc:
            raise PolicyGuardError(exc.http_status, exc.message) from exc
        return body

    # -------------------------------------------------------------- internal
    @staticmethod
    def _prepare(scan: JsonDict, finding: JsonDict, item: JsonDict) -> JsonDict:
        from .analysis import enrich_finding_item

        return enrich_finding_item(scan, finding, item, {}, 72)

    def _drain(self) -> None:
        """Claim and execute pending v1 tasks and v2 batch items until both queues are empty."""
        while True:
            with self._lock:
                claimed = self.store.claim()
            if claimed is not None:
                task_id, token = claimed
                try:
                    execute_task(self.store, task_id, token, prepare=self._prepare)
                except Exception as exc:  # execute_task records TaskFailure itself
                    logger.exception("local engine task %s failed unexpectedly", task_id)
                    try:
                        self.store.fail(task_id, f"EXECUTION_ERROR: {type(exc).__name__}: {exc}", token)
                    except Exception:
                        pass
                continue
            item_claim = batch.claim_batch_item(self.store)
            if item_claim is None:
                return
            task_id, defect_id, token = item_claim
            try:
                batch.execute_batch_item(self.store, task_id, defect_id, token, prepare=self._prepare)
            except Exception as exc:
                logger.exception("local engine batch item %s/%s failed unexpectedly", task_id, defect_id)
                try:
                    batch.fail_batch_item(self.store, task_id, defect_id,
                                          f"EXECUTION_ERROR: {type(exc).__name__}: {exc}", token)
                except Exception:
                    pass
