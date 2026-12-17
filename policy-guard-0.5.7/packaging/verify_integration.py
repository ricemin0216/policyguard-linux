"""Black-box contract verification against an isolated source, EXE or container service."""

import argparse
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import uuid
import zipfile

import httpx
import yaml

ROOT = Path(__file__).resolve().parent.parent
SOURCE = 'from flask import Flask\napp = Flask(__name__)\n@app.get("/run")\ndef run():\n    return "safe fixture"\n'


def zipped(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return output.getvalue()


def verify(client):
    spec = yaml.safe_load((ROOT/'docs/integration/openapi.yaml').read_text(encoding='utf-8'))
    try:
        from jsonschema import Draft4Validator
    except ImportError:
        Draft4Validator = None
    checked = 0

    def contract(response, path, method):
        nonlocal checked
        expected = spec['paths'][path][method]['responses'][str(response.status_code)]
        if '$ref' in expected:
            expected = spec['components']['responses'][expected['$ref'].split('/')[-1]]
        content = expected.get('content', {})
        if 'application/json' in content and Draft4Validator:
            schema = {'components': spec['components'], **content['application/json']['schema']}
            Draft4Validator(schema).validate(response.json())
            checked += 1
        return response

    def wait(task):
        deadline = time.monotonic()+30
        while time.monotonic()<deadline:
            response=contract(client.get(f'/api/v1/task/{task}/status'),'/task/{taskId}/status','get')
            assert response.status_code==200,response.text
            result=response.json()
            assert set(result)=={'status','message','data'}
            if result['status'] not in {'PENDING','RUNNING'}:
                return result
            time.sleep(.05)
        raise AssertionError('task timed out')

    health=client.get('/healthz').json()
    project='integration-smoke-'+uuid.uuid4().hex
    upload=contract(client.post('/api/v1/project/upload',data={'externalProjectId':project},
        files={'file':('source.zip',zipped({'nested/app.py':SOURCE}))}),'/project/upload','post')
    assert upload.status_code==200 and upload.json()=={'projectId':project}
    defect={'defectId':'private-D','filePath':'nested/app.py','lineNum':5,'ruleName':'命令执行','cweId':'CWE-78'}
    created=contract(client.post(f'/api/v1/task/{project}/create',json=defect),'/task/{projectId}/create','post')
    assert created.status_code==200 and created.json()['status']=='PENDING',created.text
    task=created.json()['taskId']
    result=wait(task)
    assert result['status']=='SUCCESS',result
    assert result['data']['generationStatus']=='TEMPLATE' and not result['data']['deployable']
    text=json.dumps(result)
    assert all(v not in text for v in ['private-D','nested/app.py','defectId','projectId','taskId'])
    package=client.get(f'/api/v1/task/{task}/package')
    assert package.status_code==200 and package.headers['content-type']=='application/zip'
    assert package.headers['content-disposition']==f'attachment; filename="{task}.zip"'
    with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
        assert archive.testzip() is None
        assert {'临时防护配置使用说明.txt','防护报告.md','防护策略.json'} <= set(archive.namelist())
        assert archive.read('防护报告.md').decode().startswith('# 防护报告\n')
        assert len(json.loads(archive.read('防护策略.json')))==1
    cancel_done=contract(client.post(f'/api/v1/task/{task}/cancel'),'/task/{taskId}/cancel','post')
    assert cancel_done.status_code==409 and cancel_done.json()['status']=='SUCCESS'
    bad=contract(client.post(f'/api/v1/task/{project}/create',json=[]),'/task/{projectId}/create','post')
    assert bad.status_code==400
    unknown=contract(client.get('/api/v1/task/not-found/status'),'/task/{taskId}/status','get')
    assert unknown.status_code==404
    # Same project, new source: the first task and its ZIP must stay unchanged.
    assert client.post('/api/v1/project/upload',data={'externalProjectId':project},
        files={'file':('source.zip',zipped({'110_GJB5369_4.9.1.5.c':'\n'.join(['int b;']*20)}))}).status_code==200
    memory={'defectId':'memory-D','filePath':'110_GJB5369_4.9.1.5.c','lineNum':12,
            'ruleName':'CERT-5.34 未初始化的内存被使用','language':'PRJ_CPP'}
    failed=client.post(f'/api/v1/task/{project}/create',json=memory).json()['taskId']
    failure=wait(failed)
    assert failure['status']=='FAILED' and failure['data']=={} and 'UNSUPPORTED_DEFECT_TYPE' in failure['message']
    denied=contract(client.get(f'/api/v1/task/{failed}/package'),'/task/{taskId}/package','get')
    assert denied.status_code==409 and denied.json()['status']=='FAILED'
    cancel_task=client.post(f'/api/v1/task/{project}/create',json=memory).json()['taskId']
    canceled=contract(client.post(f'/api/v1/task/{cancel_task}/cancel'),'/task/{taskId}/cancel','post')
    assert canceled.status_code==200,canceled.text
    assert client.post(f'/api/v1/task/{cancel_task}/cancel').json()==canceled.json()
    assert wait(cancel_task)=={'status':'CANCELED','message':'','data':{}}
    assert client.get(f'/api/v1/task/{cancel_task}/package').status_code==409
    assert client.get(f'/api/v1/task/{task}/package').content==package.content
    assert client.post('/api/v1/code/scan').status_code==401
    return {'health':health,'created_state':'PENDING','template_task':'SUCCESS','unsupported_memory_task':'FAILED',
            'cancel_task':'CANCELED','legacy_auth_preserved':True,'old_package_after_source_reupload_unchanged':True,
            'single_defect_zip_valid':True,'status_has_no_input_echo':True,
            'contract_validated':Draft4Validator is not None,'contract_response_checks':checked}


def native(executable):
    with tempfile.TemporaryDirectory(prefix='integration-exe-smoke-') as directory:
        directory=Path(directory)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
        env=os.environ.copy()
        env['POLICY_GUARD_DATA_DIR']=str(directory/'data')
        with (directory/'program.log').open('wb') as log:
            process=subprocess.Popen([str(executable.resolve()),'--no-browser','--port',str(port)],
                                     env=env,cwd=directory,stdout=log,stderr=log,
                                     creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            try:
                with httpx.Client(base_url=f'http://127.0.0.1:{port}',timeout=35,trust_env=False) as client:
                    deadline=time.monotonic()+60
                    while True:
                        try:
                            if client.get('/healthz').status_code==200:
                                return verify(client)
                        except httpx.TransportError:
                            pass
                        if process.poll() is not None or time.monotonic()>deadline:
                            raise RuntimeError((directory/'program.log').read_text(errors='replace')[-8000:])
                        time.sleep(.2)
            except Exception as exc:
                raise RuntimeError(str(exc)+'\n'+(directory/'program.log').read_text(errors='replace')[-8000:]) from exc
            finally:
                if os.name=='nt':
                    subprocess.run(['taskkill','/PID',str(process.pid),'/T','/F'],capture_output=True)
                else:
                    process.terminate()
                process.wait(timeout=10)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--url')
    choice.add_argument('--executable',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.executable:
        result=native(args.executable)
    else:
        with httpx.Client(base_url=args.url,timeout=35,trust_env=False) as client:
            result=verify(client)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(result,ensure_ascii=True,indent=2))
