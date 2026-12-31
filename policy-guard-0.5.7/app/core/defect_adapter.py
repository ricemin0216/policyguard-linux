"""Normalize one upstream static finding without inventing exploit evidence."""

import hashlib
import json
from pathlib import Path
import re
import zipfile

from app.core.code_workflow import MAX_FILE
from app.core.integration_projects import safe_member
from app.core.registry import VULN_STRATEGY_MAP
from app.core.target_binding import resolve_target
from app.core.upload_contract import _description_vuln_type


class TaskFailure(Exception):
    pass


CWE_TYPES = {
    78: 'rce', 94: 'rce', 89: 'sql_injection', 79: 'xss', 918: 'ssrf',
    22: 'path_traversal', 434: 'file_upload', 611: 'xxe', 1336: 'ssti',
    502: 'deserialization', 90: 'ldap_injection', 643: 'xpath_injection',
    93: 'crlf_injection', 601: 'open_redirect', 352: 'csrf', 639: 'idor',
    862: 'unauthorized_access', 943: 'nosql_injection', 1321: 'prototype_pollution',
    1021: 'clickjacking', 190: 'integer_overflow', 191: 'integer_overflow',
    416: 'use_after_free', 384: 'session_fixation', 532: 'sensitive_data_exposure',
    338: 'weak_randomness', 330: 'weak_randomness', 346: 'postmessage_origin',
    295: 'insecure_tls', 297: 'insecure_tls', 840: 'business_logic', 841: 'business_logic',
    367: 'race_condition', 362: 'race_condition', 1333: 'redos',
    287: 'weak_authentication', 306: 'weak_authentication', 307: 'weak_authentication',
    290: 'weak_authentication', 288: 'weak_authentication', 305: 'weak_authentication',
    300: 'weak_authentication', 303: 'weak_authentication', 304: 'weak_authentication',
    620: 'weak_authentication', 640: 'weak_authentication', 521: 'weak_authentication',
    798: 'weak_authentication', 613: 'weak_authentication', 294: 'weak_authentication',
    350: 'weak_authentication', 1390: 'weak_authentication', 1391: 'weak_authentication',
    327: 'weak_crypto', 326: 'weak_crypto', 325: 'weak_crypto', 328: 'weak_crypto',
    310: 'weak_crypto', 347: 'weak_crypto', 354: 'weak_crypto', 345: 'weak_crypto',
    916: 'weak_crypto', 759: 'weak_crypto', 322: 'weak_crypto', 320: 'weak_crypto',
    321: 'weak_crypto', 331: 'weak_randomness', 335: 'weak_randomness',
    400: 'resource_exhaustion', 770: 'resource_exhaustion', 835: 'resource_exhaustion',
    834: 'resource_exhaustion', 401: 'resource_exhaustion', 404: 'resource_exhaustion',
    409: 'resource_exhaustion', 248: 'resource_exhaustion', 252: 'resource_exhaustion',
    754: 'resource_exhaustion', 755: 'resource_exhaustion', 674: 'resource_exhaustion',
    703: 'resource_exhaustion', 772: 'resource_exhaustion', 789: 'resource_exhaustion',
    402: 'resource_exhaustion', 1050: 'resource_exhaustion',
    200: 'sensitive_data_exposure', 201: 'sensitive_data_exposure', 203: 'sensitive_data_exposure',
    204: 'sensitive_data_exposure', 208: 'sensitive_data_exposure', 209: 'sensitive_data_exposure',
    212: 'sensitive_data_exposure', 213: 'sensitive_data_exposure', 214: 'sensitive_data_exposure',
    255: 'sensitive_data_exposure', 256: 'sensitive_data_exposure', 257: 'sensitive_data_exposure',
    311: 'sensitive_data_exposure', 312: 'sensitive_data_exposure', 319: 'sensitive_data_exposure',
    359: 'sensitive_data_exposure', 488: 'sensitive_data_exposure', 522: 'sensitive_data_exposure',
    523: 'sensitive_data_exposure', 524: 'sensitive_data_exposure', 538: 'sensitive_data_exposure',
    598: 'sensitive_data_exposure', 612: 'sensitive_data_exposure', 614: 'sensitive_data_exposure',
    922: 'sensitive_data_exposure',
    863: 'unauthorized_access', 285: 'unauthorized_access', 269: 'unauthorized_access',
    284: 'unauthorized_access', 668: 'unauthorized_access', 552: 'unauthorized_access',
    276: 'unauthorized_access', 732: 'unauthorized_access', 266: 'unauthorized_access',
    1220: 'unauthorized_access', 669: 'unauthorized_access', 250: 'unauthorized_access',
    281: 'unauthorized_access', 915: 'unauthorized_access',
    73: 'path_traversal', 730: 'path_traversal', 59: 'path_traversal',
    23: 'path_traversal', 36: 'path_traversal',
    189: 'integer_overflow', 193: 'integer_overflow', 681: 'integer_overflow',
    682: 'integer_overflow', 704: 'integer_overflow',
    77: 'rce', 116: 'xss', 670: 'business_logic', 696: 'business_logic',
    361: 'race_condition', 363: 'race_condition', 366: 'race_condition',
    662: 'race_condition', 667: 'race_condition',
}


def defect_type(defect):
    cwe = defect.get('cweId')
    kind = None
    if cwe:
        match = re.fullmatch(r'(?:CWE-)?(\d+)', cwe.strip(), re.I)
        kind = CWE_TYPES.get(int(match[1])) if match else None
    else:
        for text in (defect.get('ruleName'), defect.get('descript'), defect.get('description')):
            if isinstance(text, str) and text.strip():
                kind = _description_vuln_type(text)
                if kind:
                    break
    if not kind or kind not in VULN_STRATEGY_MAP or kind == 'default':
        raise TaskFailure('UNSUPPORTED_DEFECT_TYPE: 当前缺陷没有有效的防护策略映射')
    return kind


def adapt_defect(store, task):
    defect = task['defect']
    try:
        path = safe_member(defect['filePath'])
    except Exception as exc:
        raise TaskFailure('INVALID_SOURCE_PATH: 缺陷路径必须相对 ZIP 根目录') from exc
    archive_path, index = store.snapshot(task['revision'])
    if path not in index:
        raise TaskFailure('SOURCE_FILE_NOT_FOUND: 源码中未找到文件：' + path)
    if index[path]['size'] > MAX_FILE:
        raise TaskFailure('SOURCE_FILE_TOO_LARGE: 单个待分析源码超过 2 MiB')
    try:
        with zipfile.ZipFile(archive_path) as archive:
            with archive.open(index[path]['member']) as member:
                payload = member.read(MAX_FILE + 1)
        if len(payload) > MAX_FILE:
            raise TaskFailure('SOURCE_FILE_TOO_LARGE: 单个待分析源码超过 2 MiB')
        source = payload.decode('utf-8-sig')
    except UnicodeError as exc:
        raise TaskFailure('SOURCE_ENCODING_ERROR: 源文件须使用 UTF-8 编码') from exc
    lines = source.splitlines()
    line = defect['lineNum']
    if not 1 <= line <= len(lines):
        raise TaskFailure('SOURCE_LINE_OUT_OF_RANGE: 缺陷行号超出源文件范围')
    from app.scanning.scanner import EXTENSIONS, _route_hint
    language = EXTENSIONS.get(Path(path).suffix.lower())
    if not language:
        raise TaskFailure('UNSUPPORTED_LANGUAGE: 当前源文件语言尚无经过验证的生成支持')
    kind = defect_type(defect)
    route = _route_hint(source, language, line)
    binding_file = store.root / 'bindings.json'
    binding = {}
    if binding_file.exists():
        try:
            bindings = json.loads(binding_file.read_text(encoding='utf-8'))
            binding = bindings.get(task['external_id'], {})
            if not isinstance(binding, dict):
                raise ValueError('binding must be an object')
            if not isinstance(binding.get('targetBaseUrl', ''), str):
                raise ValueError('targetBaseUrl must be a string')
            specific = binding.get('routes', {}).get(f'{path}:{line}', {})
            if specific:
                if not isinstance(specific['path'], str) or not isinstance(specific.get('method', '*'), str):
                    raise ValueError('path and method must be strings')
                route = {'route': specific['path'], 'method': specific.get('method', '*')}
        except (ValueError, KeyError, AttributeError, TypeError) as exc:
            raise TaskFailure('INVALID_PROJECT_BINDING: 项目部署映射配置无效') from exc
    target, scope = resolve_target(binding.get('targetBaseUrl', ''))
    internal_id = hashlib.sha256(task['external_id'].encode()).hexdigest()[:20]
    finding = {'finding_id': hashlib.sha256(defect['defectId'].encode()).hexdigest()[:20],
               'file': path, 'line': line, 'vuln_type': kind, 'language': language,
               'message': defect.get('descript') or defect['ruleName'], 'status': 'candidate',
               'detection_source': 'upstream_static', **route}
    # Numeric upstream levels have no documented cross-engine severity mapping.
    # Keep an explicit supplied label; missing/unknown values display as 未评级.
    finding['severity'] = defect.get('severity') or defect.get('levelName')
    from app.core.source_context import context_from_lines, enabled as source_context_enabled
    if source_context_enabled():
        context = context_from_lines(path, line, lines)
        if context:
            finding['source_context'] = context
    scan = {'project_id': internal_id, 'project_name': task['external_id'],
            'target_base_url': target, 'target_status': scope, 'input_type': 'upstream_static'}
    return scan, finding
