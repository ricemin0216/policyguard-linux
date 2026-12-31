from pathlib import Path

import yaml

from test_integration_api import api, upload, create, finish
from test_integration_projects import source_zip

ROOT = Path(__file__).resolve().parents[1]
JSON_MIME = 'application/json; charset=utf-8'


def test_path_project_is_authoritative_and_body_project_is_optional_metadata(api):
    assert upload(api).status_code == 200
    assert upload(api, project='body-project', content=source_zip({'root/app.py': 'print("short")\n'})).status_code == 200
    response = create(api, projectId='body-project')
    assert response.status_code == 200 and response.json()['status'] == 'PENDING'
    task = response.json()['taskId']
    result = finish(api, task)
    assert result['status'] == 'SUCCESS', result
    assert 'projectId' not in result['data']
    assert create(api, project='missing-path-project', projectId='body-project').status_code == 404


def test_original_nullable_fields_and_unknown_fields_remain_accepted(api):
    assert upload(api).status_code == 200
    original = yaml.safe_load((ROOT / 'docs/integration/upstream-openapi-v2.1.0.yaml').read_text(encoding='utf-8'))
    nullable = [name for name, spec in original['components']['schemas']['Defect']['properties'].items() if spec.get('nullable')]
    assert len(nullable) == 20
    for name in nullable:
        response = create(api, **{name: None})
        assert response.status_code == 200, (name, response.text)
        api.post('/api/v1/task/' + response.json()['taskId'] + '/cancel')


def test_all_integration_json_responses_declare_utf8_and_zip_retains_its_type(api, monkeypatch):
    uploaded = upload(api)
    assert uploaded.status_code == 200 and uploaded.headers['content-type'] == JSON_MIME
    created = create(api)
    assert created.status_code == 200 and created.headers['content-type'] == JSON_MIME
    task = created.json()['taskId']
    assert finish(api, task)['status'] == 'SUCCESS'
    status = api.get(f'/api/v1/task/{task}/status')
    assert status.headers['content-type'] == JSON_MIME
    package = api.get(f'/api/v1/task/{task}/package')
    assert package.status_code == 200 and package.headers['content-type'] == 'application/zip'
    conflict = api.post(f'/api/v1/task/{task}/cancel')
    assert conflict.status_code == 409 and conflict.headers['content-type'] == JSON_MIME
    invalid = api.post('/api/v1/task/upstream-P/create', json=[])
    assert invalid.status_code == 400 and invalid.headers['content-type'] == JSON_MIME
    missing = api.get('/api/v1/task/unknown/status')
    assert missing.status_code == 404 and missing.headers['content-type'] == JSON_MIME
    large = api.post('/api/v1/task/upstream-P/create', content=b'x'*1_000_001, headers={'content-type':'application/json'})
    assert large.status_code == 413 and large.headers['content-type'] == JSON_MIME
    pending = create(api).json()['taskId']
    canceled = api.post(f'/api/v1/task/{pending}/cancel')
    assert canceled.status_code == 200 and canceled.headers['content-type'] == JSON_MIME
    from app.core.integration_store import Store
    def unavailable(*args, **kwargs):
        raise RuntimeError('private internal details')
    monkeypatch.setattr(Store, 'create_task', unavailable)
    internal = create(api)
    assert internal.status_code == 500 and internal.headers['content-type'] == JSON_MIME
    assert internal.json() == {'message':'internal tool error'}


def test_delivered_conflict_schema_is_unambiguous_and_preserves_original_reference():
    spec = yaml.safe_load((ROOT / 'docs/integration/openapi.yaml').read_text(encoding='utf-8'))
    original = yaml.safe_load((ROOT / 'docs/integration/upstream-openapi-v2.1.0.yaml').read_text(encoding='utf-8'))
    conflict = spec['components']['responses']['Conflict']['content']['application/json']['schema']
    assert conflict == {'$ref':'#/components/schemas/TaskStateError'}
    assert len(original['components']['responses']['Conflict']['content']['application/json']['schema']['oneOf']) == 2
    assert set(original['paths']) <= set(spec['paths'])
    assert set(spec['paths']) - set(original['paths']) == {'/task/{taskId}/progress', '/project/{projectId}/progress'}
