import io
import json
import time
import zipfile

from fastapi.testclient import TestClient
import pytest

from app.main import app
from app.core.integration_store import Store
from test_integration_projects import source_zip
from test_integration_results import SOURCE


@pytest.fixture
def api():
    with TestClient(app) as client:
        yield client


def upload(api, project='upstream-P', content=None):
    return api.post('/api/v1/project/upload', data={'externalProjectId': project},
                    files={'file': ('source.zip', content or source_zip({'root/app.py': SOURCE}))})


def create(api, project='upstream-P', **extra):
    return api.post(f'/api/v1/task/{project}/create', json={
        'defectId': 'D-source-secret', 'filePath': 'root/app.py', 'lineNum': 5,
        'ruleName': '命令执行', 'aiUnknown': {'private': 'do-not-return'}, **extra})


def finish(api, task):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        response = api.get(f'/api/v1/task/{task}/status')
        assert response.status_code == 200, response.text
        result = response.json()
        assert set(result) == {'status', 'message', 'data'}
        if result['status'] not in {'PENDING', 'RUNNING'}:
            return result
        assert result['data'] == {} and result['message'] == ''
        time.sleep(.05)
    pytest.fail('task did not finish')


def test_complete_real_background_flow_requires_no_login_and_legacy_still_does(api):
    assert api.post('/api/v1/code/scan').status_code == 401
    assert upload(api).json() == {'projectId': 'upstream-P'}
    response = create(api)
    assert response.status_code == 200, response.text
    assert set(response.json()) == {'taskId', 'status'}
    assert response.json()['status'] == 'PENDING'
    task = response.json()['taskId']
    final = finish(api, task)
    assert final['status'] == 'SUCCESS', final
    assert final['data']['generationStatus'] == 'TEMPLATE'
    assert all(word not in json.dumps(final) for word in ['D-source-secret', 'root/app.py', 'aiUnknown'])
    package = api.get(f'/api/v1/task/{task}/package')
    assert package.headers['content-type'] == 'application/zip'
    assert package.headers['content-disposition'] == f'attachment; filename="{task}.zip"'
    with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
        assert archive.testzip() is None
        assert len(json.loads(archive.read('防护策略.json'))) == 1
    canceled = api.post(f'/api/v1/task/{task}/cancel')
    assert canceled.status_code == 409
    assert canceled.json()['status'] == 'SUCCESS'


@pytest.mark.parametrize('body', [[], {}, None, {'defectId': 'D', 'filePath': 'root/app.py', 'lineNum': True, 'ruleName': 'rce'}])
def test_invalid_task_body_is_400_not_422(api, body):
    response = api.post('/api/v1/task/P/create', json=body)
    assert response.status_code == 400
    assert set(response.json()) == {'message'}


def test_invalid_uploads_missing_project_ids_and_unknown_tasks(api):
    missing = api.post('/api/v1/project/upload', files={'file': ('source.zip', source_zip({'a.py':'print(1)'}))})
    assert missing.status_code == 400 and set(missing.json()) == {'message'}
    assert upload(api, project=' ').status_code == 400
    assert upload(api, content=b'bad archive').status_code == 400
    assert create(api).status_code == 404
    for action, method in [('status', api.get), ('package', api.get), ('cancel', api.post)]:
        response = method('/api/v1/task/not-a-task/' + action)
        assert response.status_code == 404 and set(response.json()) == {'message'}
    assert upload(api).status_code == 200
    assert create(api, filePath='../app.py').status_code == 400


def test_original_uninitialized_memory_example_is_business_failure(api):
    assert upload(api, content=source_zip({'110_GJB5369_4.9.1.5.c': '\n'.join(['int b;']*20)})).status_code == 200
    response = create(api, filePath='110_GJB5369_4.9.1.5.c', lineNum=12,
                      ruleName='CERT-5.34 未初始化的内存被使用', language='PRJ_CPP')
    assert response.status_code == 200
    task = response.json()['taskId']
    result = finish(api, task)
    assert result['status'] == 'FAILED' and result['data'] == {}
    assert 'UNSUPPORTED_DEFECT_TYPE' in result['message']
    response = api.get(f'/api/v1/task/{task}/package')
    assert response.status_code == 409 and response.json()['status'] == 'FAILED'


def test_running_cancellation_is_idempotent_and_does_not_publish(api):
    assert upload(api).status_code == 200
    task = create(api).json()['taskId']
    # A RUNNING state is committed before the child starts processing source.
    deadline = time.monotonic() + 10
    while api.get(f'/api/v1/task/{task}/status').json()['status'] == 'PENDING':
        assert time.monotonic() < deadline
        time.sleep(.01)
    canceled = api.post(f'/api/v1/task/{task}/cancel')
    assert canceled.status_code == 200, canceled.text
    assert canceled.json() == {'taskId': task, 'status': 'CANCELED'}
    assert api.post(f'/api/v1/task/{task}/cancel').json() == canceled.json()
    assert finish(api, task) == {'status': 'CANCELED', 'message': '', 'data': {}}
    assert api.get(f'/api/v1/task/{task}/package').status_code == 409


def test_json_body_limit_applies_without_content_length(api):
    payload = b'{"pad":"' + b'x' * 1_000_000 + b'"}'
    response = api.post('/api/v1/task/P/create', content=iter([payload[:100], payload[100:]]),
                        headers={'content-type': 'application/json'})
    assert response.status_code == 413, response.text
    assert set(response.json()) == {'message'}


def test_upload_size_limits_and_duplicate_files(api, monkeypatch):
    import app.api.routes_integration as routes
    import app.core.integration_projects as projects
    monkeypatch.setattr(projects, 'MAX_UPLOAD', 100)
    response = upload(api, content=source_zip({'app.py': SOURCE}))
    assert response.status_code == 413
    monkeypatch.setattr(routes, 'MAX_UPLOAD', 1)
    response = api.post('/api/v1/project/upload', content=iter([b'x' * (1024*1024+2)]),
                        headers={'content-type': 'multipart/form-data; boundary=x'})
    assert response.status_code == 413, response.text
    response = api.post('/api/v1/project/upload', data={'externalProjectId': 'P'},
                        files=[('file', ('one.zip', b'1')), ('file', ('two.zip', b'2'))])
    assert response.status_code == 400


def test_queue_keeps_snapshot_and_restores_status_after_restart(api):
    assert upload(api).status_code == 200
    store = api.app.state.integration_worker.store
    old_task = store.create_task('upstream-P', {'defectId':'one', 'filePath':'root/app.py', 'lineNum':5, 'ruleName':'rce'})
    assert upload(api, content=source_zip({'root/app.py': 'print(1)\n'})).status_code == 200
    new_task = store.create_task('upstream-P', {'defectId':'two', 'filePath':'root/app.py', 'lineNum':5, 'ruleName':'rce'})
    api.app.state.integration_worker.notify()
    assert finish(api, old_task)['status'] == 'SUCCESS'
    assert 'SOURCE_LINE_OUT_OF_RANGE' in finish(api, new_task)['message']
    assert Store(store.root).status(old_task)['status'] == 'SUCCESS'
