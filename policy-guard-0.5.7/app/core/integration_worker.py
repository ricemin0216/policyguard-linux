"""One host leader manages cancellable, bounded subprocess workers."""

import logging
import multiprocessing
import os
from pathlib import Path
import shutil
import signal
import subprocess
import threading
import time

from app.core import integration_batch as batch
from app.core.integration_store import Store
from app.core.runtime_config import task_timeout_seconds, task_workers

logger = logging.getLogger(__name__)


def run_child(root, task_id, token):
    if os.name != 'nt':
        os.setsid()
    from app.core.integration_results import execute_task
    execute_task(Store(root), task_id, token)


def run_batch_child(root, task_id, defect_id, token):
    if os.name != 'nt':
        os.setsid()
    batch.execute_batch_item(Store(root), task_id, defect_id, token)


class LeaderLease:
    def __init__(self, root):
        self.stream = (root / 'worker.lock').open('a+b')
        if not self.stream.tell():
            self.stream.write(b'0')
            self.stream.flush()
        self.stream.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(self.stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.stream.close()
            raise

    def close(self):
        if os.name == 'nt':
            import msvcrt
            self.stream.seek(0)
            msvcrt.locking(self.stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(self.stream, fcntl.LOCK_UN)
        self.stream.close()


def terminate(process):
    if process.is_alive():
        if os.name == 'nt':
            try:
                subprocess.run([str(Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'taskkill.exe'),
                                '/PID', str(process.pid), '/T', '/F'], capture_output=True, timeout=8,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            except (OSError, subprocess.TimeoutExpired):
                process.kill()
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                process.terminate()
        if process.is_alive():
            process.kill()
    process.join(timeout=3)


class Coordinator:
    def __init__(self, root):
        self.store = Store(root)
        self.limit = task_workers()
        self.timeout = task_timeout_seconds()
        self.stop_event = threading.Event()
        self.wakeup = threading.Event()
        self.thread = threading.Thread(target=self.run, name='integration-coordinator', daemon=True)
        self.active = {}
        self.batch_active = {}

    def start(self):
        self.thread.start()

    def notify(self):
        self.wakeup.set()

    def stop(self):
        self.stop_event.set()
        self.notify()
        self.thread.join(timeout=15)

    def cleanup(self, task_id):
        parent = self.store.root / 'tasks' / task_id
        if parent.is_dir() and self.store.task(task_id)['status'] != 'SUCCESS':
            try:
                shutil.rmtree(parent)
            except OSError:
                # A transient Windows file lock must not stop unrelated queued work.
                logger.warning('Task temporary files will be retried on restart: %s', task_id)

    def run(self):
        lease = None
        try:
            while not self.stop_event.is_set():
                if lease is None:
                    try:
                        lease = LeaderLease(self.store.root)
                    except OSError:
                        self.stop_event.wait(.2)
                        continue
                    self.store.recover()
                    for folder in (self.store.root / 'tasks').glob('T*'):
                        try:
                            self.cleanup(folder.name)
                        except Exception:
                            logger.exception('Unable to clean interrupted task %s', folder.name)
                for task_id, (process, token, started) in list(self.active.items()):
                    status = self.store.task(task_id)['status']
                    if status == 'CANCELED' or time.monotonic() - started > self.timeout:
                        if status != 'CANCELED':
                            self.store.fail(task_id, 'EXECUTION_TIMEOUT: 任务执行超时', token)
                        terminate(process)
                    if not process.is_alive():
                        process.join()
                        self.store.fail(task_id, 'WORKER_EXITED: 工作进程意外退出', token)
                        self.cleanup(task_id)
                        process.close()
                        del self.active[task_id]
                for key, (process, token, started) in list(self.batch_active.items()):
                    task_id, defect_id = key
                    item = batch.batch_item_state(self.store, task_id, defect_id)
                    if item is not None and item['status'] == 'RUNNING' and time.monotonic() - started > self.timeout:
                        batch.fail_batch_item(self.store, task_id, defect_id, 'ITEM_TIMEOUT: 任务执行超时', token)
                        terminate(process)
                    if not process.is_alive():
                        process.join()
                        batch.fail_batch_item(self.store, task_id, defect_id, 'WORKER_EXITED: 工作进程意外退出', token)
                        try:
                            batch.finalize_batch(self.store, task_id)
                        except Exception:
                            logger.exception('Unable to finalize batch %s', task_id)
                        process.close()
                        del self.batch_active[key]
                while len(self.active) + len(self.batch_active) < self.limit and not self.stop_event.is_set():
                    claimed = self.store.claim()
                    if claimed is None:
                        item_claim = batch.claim_batch_item(self.store)
                        if item_claim is None:
                            break
                        task_id, defect_id, token = item_claim
                        process = multiprocessing.get_context('spawn').Process(
                            target=run_batch_child, args=(str(self.store.root), task_id, defect_id, token), daemon=True)
                        try:
                            process.start()
                        except Exception:
                            logger.exception('Unable to start batch item %s/%s', task_id, defect_id)
                            batch.fail_batch_item(self.store, task_id, defect_id,
                                                  'WORKER_START_FAILED: 无法启动任务进程', token)
                            process.close()
                        else:
                            self.batch_active[(task_id, defect_id)] = (process, token, time.monotonic())
                        continue
                    task_id, token = claimed
                    process = multiprocessing.get_context('spawn').Process(
                        target=run_child, args=(str(self.store.root), task_id, token), daemon=True)
                    try:
                        process.start()
                    except Exception:
                        logger.exception('Unable to start task %s', task_id)
                        self.store.fail(task_id, 'WORKER_START_FAILED: 无法启动任务进程', token)
                        process.close()
                    else:
                        self.active[task_id] = (process, token, time.monotonic())
                self.wakeup.wait(.1)
                self.wakeup.clear()
        except Exception:
            logger.exception('Integration coordinator stopped unexpectedly')
        finally:
            for task_id, (process, token, _) in self.active.items():
                self.store.fail(task_id, 'EXECUTION_INTERRUPTED: 服务停止，任务执行中断', token)
                terminate(process)
                self.cleanup(task_id)
                process.close()
            self.active.clear()
            for (task_id, defect_id), (process, token, _) in self.batch_active.items():
                batch.fail_batch_item(self.store, task_id, defect_id,
                                      'EXECUTION_INTERRUPTED: 服务停止，任务执行中断', token)
                terminate(process)
                process.close()
            self.batch_active.clear()
            if lease:
                lease.close()
