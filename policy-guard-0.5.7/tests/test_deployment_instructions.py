import copy
import io
import json
from pathlib import Path
import re
import zipfile

import pytest

from app.core.deployment_instructions import DEPLOYMENT_STEPS
from app.core.patch_reports import instructions_text, write_archive
from test_code_workflow import _upload, source_client


def test_generated_package_instructions_match_real_files_and_report(source_client):
    client, _ = source_client
    scan = _upload(client, target='https://business.internal').json()
    response = client.post('/api/v1/code/patches', json={
        'scan_id': scan['scan_id'], 'selected_finding_ids': [scan['findings'][0]['finding_id']]})
    response.raise_for_status()
    result = response.json()
    item = result['policies'][0]
    with zipfile.ZipFile(io.BytesIO(client.get(result['download_url']).content)) as archive:
        guide = archive.read('临时防护配置使用说明.txt').decode()
        report = archive.read('防护报告.md').decode()
        for text in ['nginx -t', 'apachectl configtest', 'modsecurity_rules_file',
                     'RaspInstall.jar -install', '-javaagent:', 'php install.php',
                     'X-API-KEY', 'route-review.json', '-X DELETE', '撤回', 'DetectionOnly']:
            assert text in guide
        plugin = 'rasp/' + item['rendered']['openrasp']['plugin_filename']
        assert plugin in archive.namelist() and plugin in guide
        assert '有效条目索引为 0' in guide
        assert DEPLOYMENT_STEPS in guide and DEPLOYMENT_STEPS in report
        assert client.get(result['report_url']).text == report


def test_template_and_unsupported_products_have_explicit_deployment_limits():
    result = {'policies': [{'generation_status': 'template', 'rendered': {}}]}
    inventory = instructions_text(result).split('### 一、')[0]
    assert '待绑定模板 1 项' in inventory
    assert '没有可加载的 WAF' in inventory
    assert '未生成可安装的 rasp/*.js' in inventory
    assert '没有有效 APISIX' in inventory


def test_gateway_indices_refer_to_actual_package_array(tmp_path):
    empty = {'generation_status':'success', 'finding_id':'empty',
             'rendered': {'modsecurity':'', 'apisix':{'plugins':{}}, 'openrasp':{}}}
    valid = copy.deepcopy(empty)
    valid['finding_id']='valid'
    valid['rendered']['apisix']['plugins']={'uri-blocker':{'block_rules':['^/orders$']}}
    result={'policies':[{'generation_status':'failed','finding_id':'failed'}, {'generation_status':'template','finding_id':'pending','rendered':{}},empty,valid]}
    path=tmp_path/'package.zip'
    write_archive(path,result)
    with zipfile.ZipFile(path) as archive:
        entries=json.loads(archive.read('gateway/apisix.json'))
        assert len(entries)==2 and entries[1]['plugins']
        assert '有效条目索引为 1' in archive.read('临时防护配置使用说明.txt').decode()


def run_route_example(tmp_path, monkeypatch, base=None, entry=None):
    gateway=tmp_path/'gateway'
    gateway.mkdir(exist_ok=True)
    base=base or {'id':'existing','uri':'/orders/*','hosts':['shop.internal'],
                  'methods':['GET','POST'],'upstream_id':'business-upstream','priority':3,
                  'plugins':{'jwt-auth':{'header':'Authorization'}},'create_time':123}
    entry=entry or {'route':{'uri':'/*','hosts':['shop.internal'],'methods':['GET'],
                            'vars':[['uri','~~','^/orders/lookup$']]},
                    'plugins':{'uri-blocker':{'block_rules':['^/orders/lookup$']}}}
    (gateway/'original-route.json').write_text(json.dumps({'value':base}),encoding='utf-8')
    (gateway/'apisix.json').write_text(json.dumps([entry]),encoding='utf-8')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('POLICY_ENTRY_INDEX','0')
    code=re.search(r"python3 - <<'PY'\n(.*?)\nPY",DEPLOYMENT_STEPS,re.S)[1]
    exec(compile(code,'deployment-instructions:apisix','exec'),{})
    return base, json.loads((gateway/'route-review.json').read_text(encoding='utf-8'))


def test_documented_gateway_preparation_preserves_business_and_auth(tmp_path,monkeypatch):
    base,prepared=run_route_example(tmp_path,monkeypatch)
    assert prepared['uri']==base['uri']
    assert prepared['upstream_id']==base['upstream_id']
    assert prepared['plugins']['jwt-auth']==base['plugins']['jwt-auth']
    assert 'uri-blocker' in prepared['plugins']
    assert prepared['priority']==base['priority']+1
    assert prepared['methods']==['GET'] and prepared['vars']
    assert 'id' not in prepared and 'create_time' not in prepared
    assert not (tmp_path/'gateway/route-deploy.json').exists()
    assert json.loads((tmp_path/'gateway/original-route.json').read_text())['value']==base


@pytest.mark.parametrize('conflict',['host','vars','plugin'])
def test_documented_gateway_preparation_stops_on_conflicts(tmp_path,monkeypatch,conflict):
    base={'id':'old','uri':'/*','hosts':['shop.internal'],'plugins':{}}
    if conflict=='host':
        base['hosts']=['other.internal']
    elif conflict=='vars':
        base['vars']=[['arg_tenant','==','A']]
    else:
        base['plugins']={'uri-blocker':{'block_rules':['^/old$']}}
    with pytest.raises(SystemExit):
        run_route_example(tmp_path,monkeypatch,base=base)
    assert not (tmp_path/'gateway/route-review.json').exists()
