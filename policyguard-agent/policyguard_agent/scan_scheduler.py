"""Process-wide bounded concurrency for local source scans.

A single scan is CPU-heavy (Python category analysis plus a semgrep-core
subprocess). Letting every HTTP request start a scan with the default
``jobs=4`` oversubscribes cores under load and pushes scans past their time
budget (``scan_timeout``). The scheduler admits at most ``max_concurrency``
active scans and queues the rest; when the caller has not configured jobs
explicitly it also derives a safe per-scan ``jobs`` value from the CPU count.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from .type_aliases import JsonDict

DEFAULT_MAX_JOBS = 4
DEFAULT_QUEUE_TIMEOUT_SECONDS = 300.0
_JOBS_ENV_KEYS = ("POLICY_GUARD_SCAN_JOBS", "PG_AGENT_SCAN_JOBS")


class ScanQueueTimeout(RuntimeError):
    """Raised when a queued scan waits longer than the configured timeout."""


def default_max_concurrency(cpu_count: int | None = None) -> int:
    cpu = max(1, int(cpu_count or os.cpu_count() or 1))
    return max(1, min(4, cpu // 4))


def _env_positive_int(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _env_positive_float(name: str, default: float) -> float:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default


@dataclass(frozen=True)
class ScanSchedulerSnapshot:
    max_concurrency: int
    auto_jobs: int
    queue_timeout_seconds: float
    active: int
    waiting: int
    completed: int


class ScanScheduler:
    """Bounded admission for concurrent scans with optional auto jobs sizing."""

    def __init__(self, max_concurrency: int | None = None, cpu_count: int | None = None,
                 queue_timeout_seconds: float | None = None) -> None:
        self.cpu_count = max(1, int(cpu_count or os.cpu_count() or 1))
        if max_concurrency is None:
            max_concurrency = _env_positive_int(
                "PG_AGENT_SCAN_MAX_CONCURRENCY",
                _env_positive_int("POLICY_GUARD_SCAN_MAX_CONCURRENCY", default_max_concurrency(self.cpu_count)),
            )
        self.max_concurrency = max(1, int(max_concurrency))
        if queue_timeout_seconds is None:
            queue_timeout_seconds = _env_positive_float("PG_AGENT_SCAN_QUEUE_TIMEOUT", DEFAULT_QUEUE_TIMEOUT_SECONDS)
        self.queue_timeout_seconds = max(0.05, float(queue_timeout_seconds))
        self.auto_jobs = max(1, min(DEFAULT_MAX_JOBS, self.cpu_count // self.max_concurrency))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._active = 0
        self._waiting = 0
        self._completed = 0

    @staticmethod
    def _explicit_jobs(budget: JsonDict | None) -> bool:
        if budget and budget.get("jobs") is not None:
            return True
        return any((os.environ.get(key) or "").strip() for key in _JOBS_ENV_KEYS)

    @contextmanager
    def slot(self, budget: JsonDict | None = None) -> Iterator[JsonDict | None]:
        """Wait for an admission slot and yield effective scan budget overrides."""
        deadline = time.monotonic() + self.queue_timeout_seconds
        with self._cond:
            self._waiting += 1
            try:
                while self._active >= self.max_concurrency:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ScanQueueTimeout(
                            f"扫描队列等待超过 {self.queue_timeout_seconds:g}s（最大并发 {self.max_concurrency}）"
                        )
                    self._cond.wait(remaining)
                self._active += 1
            finally:
                self._waiting -= 1
            effective = dict(budget) if budget else {}
            if not self._explicit_jobs(budget):
                effective["jobs"] = self.auto_jobs
        try:
            yield effective or None
        finally:
            with self._cond:
                self._active -= 1
                self._completed += 1
                self._cond.notify()

    def snapshot(self) -> JsonDict:
        with self._lock:
            return {
                "maxConcurrency": self.max_concurrency,
                "autoJobs": self.auto_jobs,
                "queueTimeoutSeconds": self.queue_timeout_seconds,
                "active": self._active,
                "waiting": self._waiting,
                "completed": self._completed,
            }
