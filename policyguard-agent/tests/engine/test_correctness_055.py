import json
from pathlib import Path
import time

import pytest

from policyguard_engine.scanning import discover_core, scan_directory
from policyguard_engine.scanning.python_summary import find_summary_findings
from policyguard_engine.core.code_workflow import parse_vulnerability_json
from policyguard_engine.core.finding_generation import generate_finding
from policyguard_engine.core.http_scope import host_pattern
import re
import os
import shutil
import subprocess
from policyguard_engine.models.policy import Policy, PolicyRule, Condition
from policyguard_engine.renderers.openrasp import render as render_rasp

FIXTURES = Path(__file__).resolve().parent / 'data' / 'fixtures' / 'scanner_055'
CASES = json.loads((FIXTURES / 'manifest.json').read_text(encoding='utf-8'))['cases']


@pytest.mark.parametrize('case', [case for case in CASES if case['id'].startswith('python')], ids=lambda case: case['id'])
def test_reported_python_boundary(case):
    root = FIXTURES / case['id']
    sources = {file.relative_to(root).as_posix(): file.read_text(encoding='utf-8') for file in root.rglob('*.py')}
    findings = find_summary_findings(sources, time.monotonic() + 5)
    actual = [{'file': f['file'], 'line': f['line'], 'type': f['vuln_type'], 'sinks': f['related_locations']} for f in findings]
    expected = [{key: value for key, value in f.items() if key != 'route'} for f in case['expected']]
    assert actual == expected


@pytest.mark.skipif(discover_core() is None, reason='Native engine required')
@pytest.mark.parametrize('case', [case for case in CASES if case['id'].startswith('java')], ids=lambda case: case['id'])
def test_reported_java_boundary(case):
    findings = scan_directory(FIXTURES / case['id'])['findings']
    assert [{'file': f['file'], 'line': f['line'], 'type': f['vuln_type'], 'route': f.get('route')} for f in findings] == case['expected']


def test_python_all_branches_sanitize_and_keyword_only_parameter():
    sources = {'app.py': '''from flask import request
from helper import run_query
def entry():
    value = request.args["id"]
    if request.args.get("mode"):
        value = int(value)
    else:
        value = float(value)
    run_query(value=value)
''', 'helper.py': 'def run_query(*, value):\n    cursor.execute("SELECT " + value)\n'}
    assert find_summary_findings(sources, time.monotonic() + 5) == []
    sources['app.py'] = sources['app.py'].replace('value = float(value)', 'value = request.args["other"]')
    assert len(find_summary_findings(sources, time.monotonic() + 5)) == 1


def test_python_parameter_shadows_imported_callable():
    sources = {'app.py': 'from flask import request\nfrom helper import run_query\ndef entry(run_query):\n    run_query(request.args["id"])\n',
               'helper.py': 'def run_query(value):\n    cursor.execute("SELECT " + value)\n'}
    assert find_summary_findings(sources, time.monotonic() + 5) == []


@pytest.mark.parametrize('host,header', [('api.internal', 'API.INTERNAL:8080'), ('127.0.0.1', '127.0.0.1:80'), ('::1', '[::1]:8080')])
def test_host_header_guards_are_ipv6_aware(host, header):
    assert re.fullmatch(host_pattern(host), header)
    assert not re.fullmatch(host_pattern(host), '[::1]evil:80')
    assert not re.fullmatch(host_pattern(host), 'other.internal')


def test_ipv6_json_target_is_preserved():
    record = {'vuln_id': 'IPv6', 'vuln_type': 'rce', 'title': 'test', 'target': {'scheme': 'http', 'host': '::1', 'port': 8080},
              'poc': {'method': 'POST', 'uri': 'http://[::1]:8080/run', 'query': {'cmd': '; id'}}}
    vuln = parse_vulnerability_json(json.dumps(record).encode(), 'ipv6.json')
    assert vuln.target.host == '::1' and vuln.target.port == 8080


def test_confirmed_json_guards_match_dynamic_path_and_method_in_every_rule():
    record = {'vuln_id': 'SCOPE', 'vuln_type': 'rce', 'title': 'test', 'target': {'host': 'api.internal'},
              'poc': {'method': 'POST', 'uri': 'http://api.internal/users/{id}', 'query': {'cmd': '; id'}}}
    scan = {'input_type': 'vulnerability_json', 'target_base_url': 'http://api.internal', 'target_status': 'provided', 'vuln': record}
    finding = {'finding_id': 'scope', 'vuln_type': 'rce', 'route': '/users/{id}', 'method': 'POST', 'vuln': record}
    item = generate_finding(scan, finding, {}, 24)
    assert item['generation_status'] == 'success', item
    for rule in item['policy']['rules']:
        paths = [c['value'] for c in rule['conditions'] if c['field'] == 'uri']
        assert len(paths) == 1 and re.fullmatch(paths[0], '/users/42') and not re.fullmatch(paths[0], '/other')
        assert [c['value'] for c in rule['conditions'] if c['field'] == 'method'] == ['POST']
    waf = item['rendered']['modsecurity']
    assert 'REQUEST_METHOD "@streq POST"' in waf
    # Rate limiting cannot be approximated by a plain deny on its scope guards.
    assert any(alternative['rule']['type'] == 'rate_limit' for alternative in item['alternative_rules'])
    assert not any('rate_limit' in line for line in waf.splitlines() if line.startswith('SecRule '))


def test_rasp_ipv6_host_callback_rejects_malformed_brackets_and_wrong_scope():
    node = os.environ.get('POLICY_GUARD_NODE') or shutil.which('node')
    if not node:
        pytest.skip('Node required for callback test')
    policy = Policy(policy_id='IPv6', vuln_id='IPv6', vuln_type='rce', target_host='::1',
                    target_path='/run', target_path_pattern='^/run$', target_method='POST',
                    rules=[PolicyRule(rule_id='hook', type='rasp_hook', products=['rasp'], stage='runtime',
                                      conditions=[Condition(field='hook', op='regex', value='.+')])])
    source = render_rasp(policy)['plugin_source']
    harness = '''const vm=require("node:vm"); const x=JSON.parse(require("node:fs").readFileSync(0,"utf8"));
let hook; function RASP(){this.register=(name,fn)=>{hook=fn;};this.log=()=>{};}
vm.runInNewContext(x.source,{RASP,Date});
const out=x.hosts.map(host=>hook({command:"test"},{header:{host},path:"/run",method:"POST"}).action);
process.stdout.write(JSON.stringify(out));'''
    result = subprocess.run([node, '-e', harness], input=json.dumps({'source': source,
        'hosts': ['[::1]:8080', '[::1]', '::1', '[::1]evil:8080', '[::1:8080', '[::2]:8080']}),
        text=True, capture_output=True, check=True)
    assert json.loads(result.stdout) == ['block', 'block', 'block', 'ignore', 'ignore', 'ignore']
