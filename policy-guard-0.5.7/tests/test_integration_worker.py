import threading
import time

from app.core.integration_worker import Coordinator
from app.core.integration_store import Store
from app.models.integration import IntegrationError
from test_integration_projects import add_project, source_zip
from test_integration_results import SOURCE


def wait_for(check):
    deadline = time.monotonic() + 15
    while not check():
        assert time.monotonic() < deadline
        time.sleep(.02)


def blocking_child(root, task_id, token):
    from pathlib import Path
    from app.core.integration_results import execute_task
    store = Store(root)
    (store.root / 'child-started').touch()
    deadline = time.monotonic() + 12
    while not (store.root / 'release-child').exists() and time.monotonic() < deadline:
        time.sleep(.02)
    execute_task(store, task_id, token)


def queue(store):
    return store.create_task('P', {'defectId':'D', 'filePath':'src/app.py', 'lineNum':5, 'ruleName':'命令执行'})


def test_only_one_coordinator_recovers_and_processes_tasks(tmp_path, monkeypatch):
    import app.core.integration_worker as worker
    monkeypatch.setattr(worker, 'run_child', blocking_child)
    first = Coordinator(tmp_path)
    add_project(first.store, 'P', {'src/app.py':SOURCE})
    task = queue(first.store)
    first.start()
    second = Coordinator(tmp_path)
    try:
        wait_for(lambda: (tmp_path/'child-started').exists())
        second.start()
        time.sleep(.3)
        assert first.store.status(task)['status'] == 'RUNNING'
        (tmp_path/'release-child').touch()
        wait_for(lambda: first.store.status(task)['status'] == 'SUCCESS')
    finally:
        second.stop()
        first.stop()


def test_worker_timeout_terminates_child_and_retains_failure(tmp_path, monkeypatch):
    import app.core.integration_worker as worker
    monkeypatch.setattr(worker, 'run_child', blocking_child)
    coordinator = Coordinator(tmp_path)
    coordinator.timeout = 1
    add_project(coordinator.store, 'P', {'src/app.py':SOURCE})
    task = queue(coordinator.store)
    coordinator.start()
    try:
        wait_for(lambda: coordinator.store.status(task)['status'] == 'FAILED')
        wait_for(lambda: not coordinator.active)
        assert 'EXECUTION_TIMEOUT' in coordinator.store.status(task)['message']
        assert not list((tmp_path/'tasks').rglob('*.zip'))
    finally:
        coordinator.stop()


def test_restart_fails_interrupted_work_and_resumes_pending_queue(tmp_path):
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})
    interrupted = queue(store)
    assert store.claim()[0] == interrupted
    pending = queue(store)
    coordinator = Coordinator(tmp_path)
    coordinator.start()
    try:
        wait_for(lambda: store.status(pending)['status'] == 'SUCCESS')
        assert 'EXECUTION_INTERRUPTED' in store.status(interrupted)['message']
        assert store.status(interrupted)['data'] == {}
    finally:
        coordinator.stop()


def test_completion_and_cancel_race_has_one_terminal_winner(tmp_path):
    store = Store(tmp_path)
    add_project(store, 'P')
    for _ in range(6):
        task = queue(store)
        claimed, token = store.claim()
        assert claimed == task
        stage = tmp_path/'tasks'/task/'stage'
        stage.mkdir(parents=True)
        (stage/'package.zip').write_bytes(source_zip({'README.txt':'test'}))
        barrier = threading.Barrier(2)
        outcomes = {}
        def cancel():
            barrier.wait()
            try:
                store.cancel(task)
                outcomes['cancel'] = 200
            except IntegrationError as exc:
                outcomes['cancel'] = exc.http_status
        def complete():
            barrier.wait()
            outcomes['publish'] = store.publish(task, token, stage, {'generationStatus':'TEMPLATE'})
        a=threading.Thread(target=cancel)
        b=threading.Thread(target=complete)
        a.start(); b.start(); a.join(); b.join()
        status = store.status(task)['status']
        assert (status,outcomes['cancel'],outcomes['publish']) in {('SUCCESS',409,True),('CANCELED',200,False)}
        if status=='CANCELED':
            assert not (stage.parent/'published').exists()
