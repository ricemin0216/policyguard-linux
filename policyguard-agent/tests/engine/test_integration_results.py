import io
import json
import zipfile

import pytest

from policyguard_engine.core.integration_results import execute_task
from policyguard_engine.core.integration_store import Store
from test_integration_projects import add_project


SOURCE = 'from flask import Flask\napp = Flask(__name__)\n@app.get("/run")\ndef run():\n    return "ok"\n'


def task_for(store, **overrides):
    value = {'defectId': 'secret-D', 'filePath': 'src/app.py', 'lineNum': 5, 'ruleName': '命令执行',
             'projectName': 'private project', 'newAiField': {'doNotEcho': True}}
    value.update(overrides)
    task = store.create_task('P', value)
    task_id, token = store.claim()
    assert task_id == task
    return task, token


def test_single_defect_template_is_success_and_does_not_echo_inputs(tmp_path):
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE, 'other.py': 'raise Exception("must not run")'})
    task, token = task_for(store)
    execute_task(store, task, token)
    status = store.status(task)
    assert status['status'] == 'SUCCESS'
    assert status['data']['generationStatus'] == 'TEMPLATE'
    assert status['data']['missingFields'] == ['targetBaseUrl']
    assert not status['data']['deployable']
    text = json.dumps(status)
    assert all(s not in text for s in ['secret-D', 'src/app.py', 'defectId', 'projectId', 'taskId', 'newAiField'])
    with zipfile.ZipFile(store.package(task)) as archive:
        assert {'临时防护配置使用说明.txt', '防护报告.md', '防护策略.json'} <= set(archive.namelist())
        assert not {'README.txt','report.md'} & set(archive.namelist())
        assert archive.read('防护报告.md').decode().startswith('# 防护报告\n')
        assert archive.read('临时防护配置使用说明.txt').decode().startswith('临时防护配置使用说明\n')
        assert len(json.loads(archive.read('防护策略.json'))) == 1
        assert any(p.startswith('templates/') for p in archive.namelist())
        assert archive.read('waf/modsecurity.conf') == b''




def test_task_progress_reports_queued_to_done(tmp_path):
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})
    task = store.create_task('P', {'defectId': 'D-progress', 'filePath': 'src/app.py', 'lineNum': 5,
                                   'ruleName': '命令执行'})
    pending = store.task_progress(task)
    assert pending['status'] == 'PENDING'
    assert pending['progress']['stage'] == 'queued'
    assert pending['progress']['queuePosition'] == 1
    assert pending['progress']['percent'] == 0
    assert store.report_progress(task, 'wrong-token', 'analyze', 'x') is False
    claimed, token = store.claim()
    assert claimed == task
    running = store.task_progress(task)
    assert running['status'] == 'RUNNING'
    assert (running['progress']['stage'], running['progress']['step'], running['progress']['percent']) == (
        'prepare', 1, 25)
    assert running['progress']['startedAt']
    assert store.report_progress(task, token, 'analyze', '生成防护策略') is True
    execute_task(store, task, token)
    done = store.task_progress(task)
    assert done['status'] == 'SUCCESS'
    assert (done['progress']['stage'], done['progress']['percent']) == ('done', 100)
    assert done['progress']['finishedAt'] and done['progress']['detail']
    assert store.status(task)['data']['generationStatus'] == 'TEMPLATE'


def test_project_binding_generates_configuration(tmp_path):
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})
    (tmp_path / 'bindings.json').write_text(json.dumps({'P': {'targetBaseUrl': 'https://business.internal',
        'routes': {'src/app.py:5': {'path': '/actual/run', 'method': 'POST'}}}}), encoding='utf-8')
    task, token = task_for(store)
    execute_task(store, task, token)
    result = store.status(task)
    assert result['data']['generationStatus'] == 'CONFIGURATION'
    assert result['data']['deployable']
    with zipfile.ZipFile(store.package(task)) as archive:
        policy = json.loads(archive.read('防护策略.json'))[0]['policy']
        assert policy['target_host'] == 'business.internal'
        assert policy['target_path'] == '/actual/run'
        assert b'SecRule ' in archive.read('waf/modsecurity.conf')


@pytest.mark.parametrize('change,reason', [
    ({'filePath': 'app.py'}, 'SOURCE_FILE_NOT_FOUND'),
    ({'lineNum': 100}, 'SOURCE_LINE_OUT_OF_RANGE'),
    ({'ruleName': 'CERT-5.34 未初始化的内存被使用'}, 'UNSUPPORTED_DEFECT_TYPE'),
    ({'cweId': 'CWE-457'}, 'UNSUPPORTED_DEFECT_TYPE'),
])
def test_business_failures_have_no_packages(tmp_path, change, reason):
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})
    task, token = task_for(store, **change)
    execute_task(store, task, token)
    assert store.status(task)['status'] == 'FAILED'
    assert store.status(task)['data'] == {}
    assert reason in store.status(task)['message']
    assert not list((tmp_path / 'tasks').rglob('*.zip'))


def test_export_failure_and_cancel_race_never_publish_zip(tmp_path, monkeypatch):
    import policyguard_engine.core.integration_results as service
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})
    task, token = task_for(store)
    def partial(path, value):
        path.write_bytes(b'partial')
        raise OSError('disk failure')
    with monkeypatch.context() as patch:
        patch.setattr(service, 'write_archive', partial)
        execute_task(store, task, token)
    assert 'EXPORT_FAILED' in store.status(task)['message']
    assert not list((tmp_path / 'tasks').rglob('*.zip'))
    task, token = task_for(store)
    original = store.publish
    def cancel_first(*args):
        store.cancel(task)
        return original(*args)
    monkeypatch.setattr(store, 'publish', cancel_first)
    execute_task(store, task, token)
    assert store.status(task)['status'] == 'CANCELED'
    assert not list((tmp_path / 'tasks').rglob('*.zip'))


def test_project_progress_counts_completed_suggestions(tmp_path):
    from policyguard_engine.models.integration import IntegrationError
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})
    first = store.create_task('P', {'defectId': 'D-1', 'filePath': 'src/app.py', 'lineNum': 5,
                                    'ruleName': '命令执行'})
    claimed, token = store.claim()
    assert claimed == first
    execute_task(store, first, token)
    second = store.create_task('P', {'defectId': 'D-2', 'filePath': 'src/app.py', 'lineNum': 5,
                                     'ruleName': '命令执行'})
    progress = store.project_progress('P')
    assert progress['projectId'] == 'P'
    assert progress['total'] == 2 and progress['completed'] == 1 and progress['percent'] == 50
    assert progress['succeeded'] == 1 and progress['template'] == 1 and progress['configuration'] == 0
    assert progress['pending'] == 1 and progress['running'] == 0 and progress['failed'] == 0
    store.cancel(second)
    progress = store.project_progress('P')
    assert progress['completed'] == 2 and progress['canceled'] == 1 and progress['percent'] == 100
    with pytest.raises(IntegrationError) as missing:
        store.project_progress('missing')
    assert missing.value.http_status == 404
