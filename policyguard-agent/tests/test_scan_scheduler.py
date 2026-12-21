"""Scan scheduler: bounded concurrency, auto jobs sizing, explicit override, queue timeout."""

from __future__ import annotations

import threading
import time

import pytest

from policyguard_agent.scan_scheduler import (
    ScanQueueTimeout,
    ScanScheduler,
    default_max_concurrency,
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for key in (
        "PG_AGENT_SCAN_MAX_CONCURRENCY",
        "POLICY_GUARD_SCAN_MAX_CONCURRENCY",
        "PG_AGENT_SCAN_QUEUE_TIMEOUT",
        "POLICY_GUARD_SCAN_JOBS",
        "PG_AGENT_SCAN_JOBS",
    ):
        monkeypatch.delenv(key, raising=False)


def test_default_concurrency_and_auto_jobs():
    assert default_max_concurrency(10) == 2
    assert default_max_concurrency(16) == 4
    assert default_max_concurrency(8) == 2
    assert default_max_concurrency(4) == 1
    assert default_max_concurrency(2) == 1

    sched = ScanScheduler(cpu_count=10)
    assert sched.max_concurrency == 2 and sched.auto_jobs == 4
    assert ScanScheduler(cpu_count=8, max_concurrency=2).auto_jobs == 4
    assert ScanScheduler(cpu_count=10, max_concurrency=8).auto_jobs == 1
    assert ScanScheduler(cpu_count=10, max_concurrency=4).auto_jobs == 2
    assert ScanScheduler(cpu_count=4).max_concurrency == 1
    assert ScanScheduler(cpu_count=4).auto_jobs == 4


def test_env_overrides(monkeypatch):
    monkeypatch.setenv("PG_AGENT_SCAN_MAX_CONCURRENCY", "3")
    monkeypatch.setenv("PG_AGENT_SCAN_QUEUE_TIMEOUT", "1.5")
    sched = ScanScheduler(cpu_count=10)
    assert sched.max_concurrency == 3
    assert sched.auto_jobs == 3
    assert sched.queue_timeout_seconds == 1.5


def test_slot_applies_auto_jobs_and_respects_explicit(monkeypatch):
    sched = ScanScheduler(max_concurrency=2, cpu_count=10, queue_timeout_seconds=1)
    with sched.slot() as budget:
        assert budget == {"jobs": 4}
    with sched.slot({"timeout_seconds": 30}) as budget:
        assert budget == {"timeout_seconds": 30, "jobs": 4}
    with sched.slot({"jobs": 2}) as budget:
        assert budget == {"jobs": 2}

    monkeypatch.setenv("POLICY_GUARD_SCAN_JOBS", "3")
    with sched.slot() as budget:
        assert budget is None
    with sched.slot({"jobs": 1}) as budget:
        assert budget == {"jobs": 1}


def test_slot_bounds_concurrent_scans_and_tracks_stats():
    sched = ScanScheduler(max_concurrency=2, cpu_count=10, queue_timeout_seconds=2)
    release = threading.Event()
    lock = threading.Lock()
    state = {"active": 0, "peak": 0}

    def worker():
        with sched.slot() as budget:
            assert budget == {"jobs": 4}
            with lock:
                state["active"] += 1
                state["peak"] = max(state["peak"], state["active"])
            release.wait(timeout=5)
            with lock:
                state["active"] -= 1

    threads = [threading.Thread(target=worker) for _ in range(3)]
    for thread in threads:
        thread.start()
    deadline = time.time() + 3
    while time.time() < deadline:
        snap = sched.snapshot()
        if snap["active"] == 2 and snap["waiting"] == 1:
            break
        time.sleep(0.01)
    snap = sched.snapshot()
    assert snap["active"] == 2
    assert snap["waiting"] == 1
    assert snap["maxConcurrency"] == 2
    assert snap["autoJobs"] == 4
    assert state["peak"] == 2
    release.set()
    for thread in threads:
        thread.join(timeout=5)
    done = sched.snapshot()
    assert done["active"] == 0 and done["waiting"] == 0 and done["completed"] == 3


def test_queue_timeout_raises_when_slots_busy():
    sched = ScanScheduler(max_concurrency=1, cpu_count=4, queue_timeout_seconds=0.1)
    with sched.slot():
        with pytest.raises(ScanQueueTimeout, match="扫描队列等待超过"):
            with sched.slot():
                pass
    assert sched.snapshot()["completed"] == 1
    assert sched.snapshot()["active"] == 0
