"""Task execution progress: stage transitions in the store and the read-only progress endpoint."""

import time

import pytest

from app.core.integration_store import Store, integration_root
from app.models.integration import IntegrationError
from test_integration_api import api, upload, create, finish
from test_integration_projects import add_project

JSON_MIME = 'application/json; charset=utf-8'
DEFECT = {'defectId': 'D-progress', 'filePath': 'src/app.py', 'lineNum': 5, 'ruleName': '命令执行'}
SOURCE = 'from flask import Flask\napp = Flask(__name__)\n@app.get("/run")\ndef run():\n    return "ok"\n'


def _slow_child(root, task_id, token):
    """Spawn-safe worker: keeps the task RUNNING (prepare stage) until release-child is touched."""
    from pathlib import Path
    from app.core.integration_results import execute_task
    base = Path(root)
    (base / 'child-started').touch()
    deadline = time.monotonic() + 20
    while not (base / 'release-child').exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    execute_task(Store(root), task_id, token)


def _wait_for(check, timeout=15):
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline
        time.sleep(0.02)


def test_progress_stages_follow_task_lifecycle(tmp_path):
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})
    first = store.create_task('P', DEFECT)
    second = store.create_task('P', {**DEFECT, 'defectId': 'D-progress-2'})

    pending = store.task_progress(first)
    assert pending['taskId'] == first and pending['status'] == 'PENDING'
    progress = pending['progress']
    assert progress['stage'] == 'queued' and progress['stageLabel'] == '排队中'
    assert (progress['step'], progress['totalSteps'], progress['percent']) == (0, 4, 0)
    assert progress['queuePosition'] == 1
    assert progress['startedAt'] is None and progress['elapsedSeconds'] is None
    assert 'finishedAt' not in progress
    assert store.task_progress(second)['progress']['queuePosition'] == 2

    task_id, token = store.claim()
    assert task_id == first
    running = store.task_progress(first)
    progress = running['progress']
    assert running['status'] == 'RUNNING'
    assert progress['stage'] == 'prepare' and progress['step'] == 1 and progress['percent'] == 25
    assert progress['queuePosition'] is None
    assert progress['startedAt'] and progress['updatedAt'] >= progress['startedAt']
    assert isinstance(progress['elapsedSeconds'], float) and progress['elapsedSeconds'] >= 0
    assert store.task_progress(second)['progress']['queuePosition'] == 1  # 第一位已被领取

    assert store.report_progress(first, 'wrong-token', 'analyze', '不应写入') is False
    assert store.task_progress(first)['progress']['stage'] == 'prepare'
    assert store.report_progress(first, token, 'analyze', '生成防护策略') is True
    progress = store.task_progress(first)['progress']
    assert progress['stage'] == 'analyze' and progress['stageLabel'] == '策略分析'
    assert (progress['step'], progress['percent']) == (2, 50)
    assert progress['detail'] == '生成防护策略'
    assert progress['startedAt'] == running['progress']['startedAt']
    assert store.report_progress(first, token, 'package', '导出交付包') is True
    assert store.task_progress(first)['progress']['percent'] == 75

    staging = tmp_path / 'stage-publish'
    staging.mkdir()
    (staging / 'package.zip').write_bytes(b'zip')
    (tmp_path / 'tasks' / first).mkdir(parents=True)
    result = {'generationStatus': 'TEMPLATE', 'deployable': False, 'missingFields': ['targetBaseUrl'],
              'validation': {'integrityPassed': True, 'conflictFree': True, 'scope': 'structure_and_conflicts_only'},
              'products': [{'name': 'modsecurity', 'status': 'TEMPLATE'}]}
    assert store.publish(first, token, staging, result) is True
    done = store.task_progress(first)
    assert done['status'] == 'SUCCESS'
    progress = done['progress']
    assert progress['stage'] == 'done' and progress['stageLabel'] == '完成'
    assert (progress['step'], progress['percent']) == (4, 100)
    assert progress['finishedAt'] and progress['elapsedSeconds'] is not None
    # status 三字段契约不变
    status = store.status(first)
    assert set(status) == {'status', 'message', 'data'}
    assert status['data'] == result and status['message'] == ''


def test_cancel_fail_and_recover_update_progress(tmp_path):
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})

    queued = store.create_task('P', DEFECT)
    store.cancel(queued)
    canceled = store.task_progress(queued)
    assert canceled['status'] == 'CANCELED'
    assert canceled['progress']['stage'] == 'canceled' and canceled['progress']['stageLabel'] == '已取消'
    assert canceled['progress']['percent'] == 0 and canceled['progress']['finishedAt']

    running = store.create_task('P', DEFECT)
    task_id, token = store.claim()
    assert task_id == running
    store.report_progress(running, token, 'analyze', '生成防护策略')
    store.cancel(running)
    canceled = store.task_progress(running)['progress']
    assert canceled['stage'] == 'canceled' and canceled['percent'] == 50 and canceled['finishedAt']

    failed = store.create_task('P', DEFECT)
    task_id, token = store.claim()
    assert task_id == failed
    store.report_progress(failed, token, 'analyze', '生成防护策略')
    store.fail(failed, 'EXECUTION_TIMEOUT: 任务执行超时', token)
    progress = store.task_progress(failed)['progress']
    assert progress['stage'] == 'failed' and progress['stageLabel'] == '失败'
    assert progress['detail'] == 'EXECUTION_TIMEOUT: 任务执行超时'
    assert progress['percent'] == 50 and progress['finishedAt']
    assert store.status(failed)['message'] == 'EXECUTION_TIMEOUT: 任务执行超时'

    recovered = store.create_task('P', DEFECT)
    store.claim()
    store.recover()
    restored = store.task_progress(recovered)
    assert restored['status'] == 'FAILED'
    assert restored['progress']['stage'] == 'failed'
    assert restored['progress']['detail'] == '服务重启，任务执行中断'
    assert restored['progress']['finishedAt']


def test_progress_endpoint_reports_running_and_terminal_stages(api, monkeypatch):
    import app.core.integration_worker as worker

    monkeypatch.setattr(worker, 'run_child', _slow_child)
    assert upload(api).status_code == 200
    created = create(api)
    assert created.status_code == 200
    task = created.json()['taskId']
    root = integration_root().resolve()
    (root / 'release-child').unlink(missing_ok=True)
    (root / 'child-started').unlink(missing_ok=True)
    _wait_for(lambda: (root / 'child-started').exists())

    running = api.get(f'/api/v1/task/{task}/progress')
    assert running.status_code == 200
    assert running.headers['content-type'] == JSON_MIME
    body = running.json()
    assert set(body) == {'taskId', 'status', 'progress'}
    assert body['taskId'] == task and body['status'] == 'RUNNING'
    progress = body['progress']
    assert progress['stage'] == 'prepare' and progress['stageLabel'] == '准备缺陷上下文'
    assert (progress['step'], progress['totalSteps'], progress['percent']) == (1, 4, 25)
    assert progress['startedAt'] and progress['updatedAt']
    assert isinstance(progress['elapsedSeconds'], float)
    assert progress['queuePosition'] is None
    # 原 status 契约在 RUNNING 期间保持不变
    status = api.get(f'/api/v1/task/{task}/status')
    assert status.json() == {'status': 'RUNNING', 'message': '', 'data': {}}

    (root / 'release-child').touch()
    final = finish(api, task)
    assert final['status'] == 'SUCCESS'
    done = api.get(f'/api/v1/task/{task}/progress').json()
    assert done['status'] == 'SUCCESS'
    progress = done['progress']
    assert progress['stage'] == 'done' and progress['stageLabel'] == '完成'
    assert (progress['step'], progress['percent']) == (4, 100)
    assert progress['finishedAt'] and progress['detail']
    assert isinstance(progress['elapsedSeconds'], float)

    missing = api.get('/api/v1/task/unknown/progress')
    assert missing.status_code == 404 and set(missing.json()) == {'message'}
    assert api.get('/api/v1/task/not-a-task/progress').status_code == 404
    query = api.get(f'/api/v1/task/{task}/progress?verbose=1')
    assert query.status_code == 400 and set(query.json()) == {'message'}


def _publish(store, task_id, token, tmp_path, generation="TEMPLATE"):
    staging = tmp_path / f"stage-{task_id}"
    staging.mkdir()
    (staging / "package.zip").write_bytes(b"zip")
    (tmp_path / "tasks" / task_id).mkdir(parents=True, exist_ok=True)
    result = {"generationStatus": generation, "deployable": generation != "TEMPLATE",
              "missingFields": ["targetBaseUrl"] if generation == "TEMPLATE" else [],
              "validation": {"integrityPassed": True, "conflictFree": True, "scope": "structure_and_conflicts_only"},
              "products": []}
    assert store.publish(task_id, token, staging, result) is True


def test_project_progress_counts_completed_suggestions(tmp_path):
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})

    for generation in ("TEMPLATE", "CONFIGURATION"):
        task = store.create_task('P', DEFECT)
        task_id, token = store.claim()
        assert task_id == task
        _publish(store, task_id, token, tmp_path, generation)

    failed = store.create_task('P', DEFECT)
    task_id, token = store.claim()
    assert task_id == failed
    store.fail(task_id, 'EXECUTION_TIMEOUT: 任务执行超时', token)

    canceled = store.create_task('P', DEFECT)
    store.cancel(canceled)

    running = store.create_task('P', DEFECT)
    pending = store.create_task('P', DEFECT)
    task_id, token = store.claim()
    assert task_id == running

    progress = store.project_progress('P')
    assert set(progress) == {'projectId', 'total', 'completed', 'percent', 'succeeded', 'template',
                             'configuration', 'failed', 'canceled', 'pending', 'running', 'updatedAt'}
    assert progress['projectId'] == 'P'
    assert progress['total'] == 6 and progress['completed'] == 4 and progress['percent'] == 67
    assert progress['succeeded'] == 2 and progress['template'] == 1 and progress['configuration'] == 1
    assert progress['failed'] == 1 and progress['canceled'] == 1
    assert progress['pending'] == 1 and progress['running'] == 1
    assert progress['updatedAt']

    with pytest.raises(IntegrationError) as missing:
        store.project_progress('missing-project')
    assert missing.value.http_status == 404


def test_project_progress_endpoint_reports_completed_counts(api):
    assert upload(api).status_code == 200
    first = create(api).json()['taskId']
    second = create(api, defectId='D-source-second').json()['taskId']
    assert finish(api, first)['status'] == 'SUCCESS'
    assert finish(api, second)['status'] == 'SUCCESS'
    response = api.get('/api/v1/project/upstream-P/progress')
    assert response.status_code == 200
    assert response.headers['content-type'] == JSON_MIME
    body = response.json()
    assert set(body) == {'projectId', 'total', 'completed', 'percent', 'succeeded', 'template',
                         'configuration', 'failed', 'canceled', 'pending', 'running', 'updatedAt'}
    assert body['projectId'] == 'upstream-P'
    assert body['total'] == 2 and body['completed'] == 2 and body['percent'] == 100
    assert body['succeeded'] == 2 and body['template'] == 2 and body['configuration'] == 0
    assert body['failed'] == 0 and body['canceled'] == 0 and body['pending'] == 0 and body['running'] == 0
    missing = api.get('/api/v1/project/no-such-project/progress')
    assert missing.status_code == 404 and set(missing.json()) == {'message'}
