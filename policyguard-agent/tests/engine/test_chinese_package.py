import io
import json
import zipfile

import pytest

from policyguard_engine.core.finding_labels import finding_information
from policyguard_engine.core.patch_reports import markdown_report, write_archive, instructions_text
from policyguard_engine.core.integration_results import execute_task
from policyguard_engine.core.integration_store import Store
from test_integration_projects import add_project
from test_integration_results import task_for, SOURCE


def test_multiple_findings_labels_and_chinese_archive_names(tmp_path):
    items = []
    for i, (kind, severity) in enumerate([('sql_injection', 'high'), ('xss', 'medium')]):
        items.append({'finding_id': str(i), 'finding': {'file': 'app.py', 'line': i + 1, 'vuln_type': kind, 'severity': severity},
                      'policy': {'vuln_type': kind}, 'generation_status': 'template', 'rendered': {}})
    result = {'policies': items, 'warnings': ['保留真实验证范围说明']}
    path = tmp_path / 'result.zip'
    write_archive(path, result)
    with zipfile.ZipFile(path) as zipped:
        assert {'配置包清单.json', '防护策略.json', '防护报告.md', '临时防护配置使用说明.txt'} <= set(zipped.namelist())
        assert not {'manifest.json', 'policies.json'} & set(zipped.namelist())
        manifest = json.loads(zipped.read('配置包清单.json'))
        assert 'warnings' not in manifest
        assert [item['漏洞类型'] for item in manifest['漏洞信息']] == ['SQL注入', '跨站脚本']
        assert [item['漏洞严重等级'] for item in manifest['漏洞信息']] == ['高危', '中危']
        assert manifest['验证说明'] == result['warnings']
        policies = json.loads(zipped.read('防护策略.json'))
        assert [item['漏洞严重等级'] for item in policies] == ['高危', '中危']
        assert policies[0]['policy']['vuln_type'] == 'sql_injection'
    report = markdown_report(result)
    assert '代码漏洞类型：SQL注入；漏洞严重等级：高危' in report
    assert '- 漏洞严重等级：中危' in report
    assert report.index('代码漏洞类型') < report.index('## 缺陷') < report.index('## 验证说明')
    assert '保留真实验证范围说明' in instructions_text(result)


@pytest.mark.parametrize('level,expected', [('HIGH', '高危'), ('严重', '严重'), (None, '未评级'), ('警告', '未评级')])
def test_upstream_severity_is_not_guessed(tmp_path, level, expected):
    store = Store(tmp_path)
    add_project(store, 'P', {'src/app.py': SOURCE})
    task, token = task_for(store, **({'levelName': level} if level is not None else {}))
    execute_task(store, task, token)
    assert store.status(task)['status'] == 'SUCCESS'
    with zipfile.ZipFile(store.package(task)) as archive:
        info = json.loads(archive.read('配置包清单.json'))['漏洞信息'][0]
        assert info['漏洞类型'] == '远程代码执行'
        assert info['漏洞严重等级'] == expected
        assert expected in archive.read('防护报告.md').decode()
    assert 'severity' not in store.status(task)['data']
