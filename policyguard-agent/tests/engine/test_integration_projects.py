import io
from pathlib import Path
import zipfile

import pytest
from pydantic import ValidationError

from policyguard_engine.core.integration_projects import commit_project, safe_member
from policyguard_engine.core.integration_store import Store
from policyguard_engine.models.integration import Defect, IntegrationError


def source_zip(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return stream.getvalue()


def add_project(store, external='Project', files=None):
    import hashlib
    content = source_zip(files or {'src/app.py': 'print(1)\n'})
    path = store.root / 'uploaded.zip'
    path.write_bytes(content)
    commit_project(store, external, path, hashlib.sha256(content).hexdigest())


def test_project_snapshot_overwrite_is_atomic_and_ids_are_case_sensitive(tmp_path):
    store = Store(tmp_path)
    add_project(store)
    old = store.create_task('Project', {'defectId': 'old'})
    add_project(store, files={'src/app.py': 'print(2)\n'})
    new = store.create_task('Project', {'defectId': 'new'})
    assert store.task(old)['revision'] != store.task(new)['revision']
    assert 'src/app.py' in store.snapshot(store.task(old)['revision'])[1]
    with pytest.raises(IntegrationError) as failure:
        store.create_task('project', {})
    assert failure.value.http_status == 404
    bad = tmp_path / 'bad.zip'
    bad.write_bytes(b'not a zip')
    with pytest.raises(IntegrationError):
        commit_project(store, 'Project', bad, 'bad')
    assert store.task(store.create_task('Project', {}))['revision'] == store.task(new)['revision']
    assert Store(tmp_path).task(old)['status'] == 'PENDING'


@pytest.mark.parametrize('name', ['/abs.py', '../app.py', 'x/../app.py', 'x\\app.py', 'C:/a.py', './app.py'])
def test_source_paths_must_be_exact_relative_zip_paths(name):
    with pytest.raises(IntegrationError):
        safe_member(name)


def test_upload_preserves_nested_and_build_paths_and_rejects_empty_zip(tmp_path):
    store = Store(tmp_path)
    add_project(store, files={'root/build/app.c': 'int x;', 'root/app.py': 'print(1)'})
    task = store.task(store.create_task('Project', {}))
    assert set(store.snapshot(task['revision'])[1]) == {'root/build/app.c', 'root/app.py'}
    p = tmp_path / 'empty.zip'
    p.write_bytes(source_zip({}))
    with pytest.raises(IntegrationError):
        commit_project(store, 'Project', p, 'empty')


def test_cobot_input_is_strict_but_unknown_fields_are_allowed():
    value = {'defectId': 'D', 'filePath': 'app.c', 'lineNum': 1, 'ruleName': 'unknown', 'newAiField': None}
    assert Defect.model_validate(value).model_extra == {'newAiField': None}
    for key, bad in [('lineNum', True), ('lineNum', '1'), ('lineNum', 0), ('ruleName', ' '), ('defectId', 12)]:
        with pytest.raises(ValidationError):
            Defect.model_validate({**value, key: bad})


def test_cancellation_and_recovery_have_monotonic_terminal_states(tmp_path):
    store = Store(tmp_path)
    add_project(store)
    canceled = store.create_task('Project', {})
    store.cancel(canceled)
    store.cancel(canceled)
    assert store.status(canceled) == {'status': 'CANCELED', 'message': '', 'data': {}}
    task = store.create_task('Project', {})
    claimed, token = store.claim()
    assert claimed == task
    store.recover()
    assert 'EXECUTION_INTERRUPTED' in store.status(task)['message']
    with pytest.raises(IntegrationError) as error:
        store.cancel(task)
    assert error.value.http_status == 409
    with pytest.raises(IntegrationError) as error:
        store.package(canceled)
    assert error.value.status == 'CANCELED'
