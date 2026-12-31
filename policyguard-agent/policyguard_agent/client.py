"""Thin, typed client over the PolicyGuard integration API (contract 2.1.x)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from .config import AgentConfig
from .errors import PolicyGuardError, TransportError
from .type_aliases import JsonDict

if TYPE_CHECKING:
    from .local_engine import LocalEngineClient


class PolicyGuardClient:
    """Five-endpoint integration client; never touches PolicyGuard internals."""

    def __init__(self, config: AgentConfig):
        self.config = config
        self._http = httpx.Client(
            base_url=config.api_base,
            headers=config.headers,
            timeout=httpx.Timeout(config.timeout, connect=min(10.0, config.timeout)),
            verify=config.verify_tls,
            follow_redirects=False,
        )
        self._v2 = httpx.Client(
            base_url=self._v2_base(),
            headers=config.headers,
            timeout=httpx.Timeout(config.timeout, connect=min(10.0, config.timeout)),
            verify=config.verify_tls,
            follow_redirects=False,
        )

    def _v2_base(self) -> str:
        base = self.config.base_url.rstrip("/")
        if base.endswith("/api/v1"):
            return base[: -len("/api/v1")] + "/api/v2"
        return base + "/api/v2"

    def close(self) -> None:
        self._http.close()
        self._v2.close()

    def __enter__(self) -> "PolicyGuardClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _message(response: httpx.Response) -> str:
        try:
            body = response.json()
        except ValueError:
            text = (response.text or "").strip()
            return text[:500] or response.reason_phrase
        if isinstance(body, dict):
            for key in ("message", "detail", "error"):
                value = body.get(key)
                if isinstance(value, str) and value:
                    return value
            return json.dumps(body, ensure_ascii=False)[:500]
        return str(body)[:500]

    def _raise(self, response: httpx.Response) -> None:
        raise PolicyGuardError(response.status_code, self._message(response), self._safe_json(response))

    @staticmethod
    def _safe_json(response: httpx.Response) -> Any:
        try:
            return response.json()
        except ValueError:
            return None

    def _get(self, path: str, *, retries: int = 2) -> httpx.Response:
        last: Exception | None = None
        for attempt in range(retries + 1):
            try:
                response = self._http.get(path)
            except httpx.HTTPError as exc:
                last = TransportError(f"{type(exc).__name__}: {exc}")
            else:
                if response.status_code >= 500 and attempt < retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                return response
            if attempt < retries:
                time.sleep(0.5 * (attempt + 1))
        raise last if last else TransportError("request failed")

    # ------------------------------------------------------------------- API
    def health(self) -> JsonDict:
        """Probe an existing route; a 404 still proves the service is up."""
        try:
            response = self._http.get("/task/__pg_agent_probe__/status", timeout=5.0)
        except httpx.HTTPError as exc:
            raise TransportError(f"cannot reach PolicyGuard at {self.config.base_url}: {exc}") from exc
        if response.status_code in (401, 403):
            raise PolicyGuardError(response.status_code, "鉴权失败：检查 PG_AGENT_TOKEN / 反向代理配置", self._safe_json(response))
        return {
            "alive": True,
            "baseUrl": self.config.base_url,
            "probeStatus": response.status_code,
        }

    def upload_project(self, project_id: str, zip_path: str | Path) -> JsonDict:
        path = Path(zip_path)
        if not path.is_file():
            raise FileNotFoundError(f"source ZIP not found: {path}")
        with path.open("rb") as handle:
            files = {"file": (path.name, handle, "application/zip")}
            data = {"externalProjectId": project_id}
            try:
                response = self._http.post("/project/upload", data=data, files=files)
            except httpx.HTTPError as exc:
                raise TransportError(f"upload failed: {exc}") from exc
        if response.status_code != 200:
            self._raise(response)
        body: JsonDict = self._safe_json(response) or {}
        if body.get("projectId") != project_id:
            raise PolicyGuardError(
                response.status_code,
                f"服务端返回的项目 ID 不一致：{body.get('projectId')!r} != {project_id!r}",
                body,
            )
        return body

    def create_task(self, project_id: str, defect_payload: JsonDict) -> JsonDict:
        try:
            response = self._http.post(f"/task/{project_id}/create", json=defect_payload)
        except httpx.HTTPError as exc:
            raise TransportError(f"create task failed: {exc}") from exc
        if response.status_code != 200:
            self._raise(response)
        body: JsonDict = self._safe_json(response) or {}
        if not body.get("taskId"):
            raise PolicyGuardError(response.status_code, "服务端未返回 taskId", body)
        return body

    def task_status(self, task_id: str) -> JsonDict:
        response = self._get(f"/task/{task_id}/status")
        if response.status_code != 200:
            self._raise(response)
        body = self._safe_json(response)
        if not isinstance(body, dict) or "status" not in body:
            raise PolicyGuardError(response.status_code, "状态响应缺少 status 字段", body)
        return body

    def task_progress(self, task_id: str) -> JsonDict:
        """Read the optional stage-progress endpoint; older servers without it raise PolicyGuardError."""
        response = self._get(f"/task/{task_id}/progress")
        if response.status_code != 200:
            self._raise(response)
        body = self._safe_json(response)
        if not isinstance(body, dict) or "progress" not in body:
            raise PolicyGuardError(response.status_code, "进度响应缺少 progress 字段", body)
        return body

    def project_progress(self, project_id: str) -> JsonDict:
        """Aggregate progress: how many vulnerability config suggestions have completed for a project."""
        response = self._get(f"/project/{project_id}/progress")
        if response.status_code != 200:
            self._raise(response)
        body = self._safe_json(response)
        if not isinstance(body, dict) or "completed" not in body:
            raise PolicyGuardError(response.status_code, "项目进度响应缺少 completed 字段", body)
        return body

    def download_package(self, task_id: str, dest_path: str | Path) -> Path:
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        try:
            with self._http.stream("GET", f"/task/{task_id}/package", timeout=httpx.Timeout(120.0, connect=10.0)) as response:
                if response.status_code != 200:
                    response.read()
                    self._raise(response)
                with tmp.open("wb") as handle:
                    for chunk in response.iter_bytes():
                        handle.write(chunk)
        except httpx.HTTPError as exc:
            tmp.unlink(missing_ok=True)
            raise TransportError(f"download package failed: {exc}") from exc
        os.replace(tmp, dest)
        return dest

    def cancel_task(self, task_id: str) -> JsonDict:
        try:
            response = self._http.post(f"/task/{task_id}/cancel")
        except httpx.HTTPError as exc:
            raise TransportError(f"cancel failed: {exc}") from exc
        if response.status_code != 200:
            self._raise(response)
        body: JsonDict = self._safe_json(response) or {}
        return body


    def v2_upload_project(self, project_id: str, zip_path: str | Path) -> JsonDict:
        """Upload an immutable v2 source archive; returns {projectId, sourceArchiveId, sha256}."""
        path = Path(zip_path)
        if not path.is_file():
            raise FileNotFoundError(f"source ZIP not found: {path}")
        with path.open("rb") as handle:
            files = {"file": (path.name, handle, "application/zip")}
            try:
                response = self._v2.post("/project/upload", data={"externalProjectId": project_id}, files=files)
            except httpx.HTTPError as exc:
                raise TransportError(f"upload failed: {exc}") from exc
        if response.status_code != 200:
            self._raise(response)
        return self._safe_json(response) or {}

    def v2_upload_verification_package(self, project_id: str, archive_id: str,
                                       zip_path: str | Path) -> JsonDict:
        path = Path(zip_path)
        if not path.is_file():
            raise FileNotFoundError(f"evidence zip not found: {path}")
        with path.open("rb") as handle:
            files = {"file": (path.name, handle, "application/zip")}
            try:
                response = self._v2.post(f"/project/{project_id}/verification-package",
                                         data={"sourceArchiveId": archive_id}, files=files)
            except httpx.HTTPError as exc:
                raise TransportError(f"evidence upload failed: {exc}") from exc
        if response.status_code != 200:
            self._raise(response)
        return self._safe_json(response) or {}

    def v2_create_batch(self, project_id: str, payload: JsonDict, idempotency_key: str) -> JsonDict:
        try:
            response = self._v2.post(f"/task/{project_id}/create-batch", json=payload,
                                     headers={"Idempotency-Key": idempotency_key})
        except httpx.HTTPError as exc:
            raise TransportError(f"create batch failed: {exc}") from exc
        if response.status_code not in (200, 202):
            self._raise(response)
        body: JsonDict = self._safe_json(response) or {}
        if not body.get("taskId"):
            raise PolicyGuardError(response.status_code, "服务端未返回 taskId", body)
        return body

    def v2_batch_status(self, task_id: str) -> JsonDict:
        try:
            response = self._v2.get(f"/task/{task_id}/status")
        except httpx.HTTPError as exc:
            raise TransportError(f"batch status failed: {exc}") from exc
        if response.status_code != 200:
            self._raise(response)
        body = self._safe_json(response)
        if not isinstance(body, dict) or "status" not in body:
            raise PolicyGuardError(response.status_code, "状态响应缺少 status 字段", body)
        return body

    def v2_batch_package(self, task_id: str, dest_path: str | Path) -> Path:
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        try:
            with self._v2.stream("GET", f"/task/{task_id}/package",
                                 timeout=httpx.Timeout(120.0, connect=10.0)) as response:
                if response.status_code != 200:
                    response.read()
                    self._raise(response)
                with tmp.open("wb") as handle:
                    for chunk in response.iter_bytes():
                        handle.write(chunk)
        except httpx.HTTPError as exc:
            tmp.unlink(missing_ok=True)
            raise TransportError(f"download batch package failed: {exc}") from exc
        os.replace(tmp, dest)
        return dest

    def v2_cancel_batch(self, task_id: str) -> JsonDict:
        try:
            response = self._v2.post(f"/task/{task_id}/cancel")
        except httpx.HTTPError as exc:
            raise TransportError(f"cancel batch failed: {exc}") from exc
        if response.status_code not in (200, 202):
            self._raise(response)
        body: JsonDict = self._safe_json(response) or {}
        return body


def build_client(config: AgentConfig) -> "PolicyGuardClient | LocalEngineClient":
    """Return the in-process engine client (engine=local) or the remote HTTP client."""
    if getattr(config, "engine", "local") == "local":
        from .local_engine import LocalEngineClient

        return LocalEngineClient(config)
    return PolicyGuardClient(config)
