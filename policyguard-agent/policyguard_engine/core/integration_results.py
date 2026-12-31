"""Single-defect execution and atomic artifact publication."""

from datetime import datetime, timezone
import json
import logging
import shutil
from tempfile import TemporaryDirectory
import zipfile
from typing import Any

from policyguard_engine.type_aliases import JsonDict
from policyguard_engine.core.defect_adapter import adapt_defect, TaskFailure
from policyguard_engine.core.finding_generation import generate_finding
from policyguard_engine.core.patch_reports import markdown_report, write_archive, REPORT_FILENAME


def public_result(item: JsonDict) -> JsonDict:
    # An explicit output whitelist: never return findings, identities or timestamps.
    return {'generationStatus': 'TEMPLATE' if item['generation_status'] == 'template' else 'CONFIGURATION',
            'deployable': item['deployable'],
            'missingFields': [{'target_base_url': 'targetBaseUrl', 'target_path': 'targetPath'}[name]
                              for name in item.get('missing_fields', [])],
            'validation': {'integrityPassed': item['validation']['integrity_passed'],
                           'conflictFree': item['validation']['conflict_free'],
                           'scope': 'structure_and_conflicts_only'},
            'products': [{'name': name, 'status': ('TEMPLATE' if item['generation_status'] == 'template' else 'CONFIGURATION')
                         if value['status'] == 'generated' else 'UNSUPPORTED'}
                         for name, value in item['product_results'].items()]}


def execute_task(store: Any, task_id: str, token: str, prepare: Any = None) -> None:
    task = store.task(task_id)
    if task['status'] != 'RUNNING' or task['run_token'] != token:
        return
    parent = store.root / 'tasks' / task_id
    parent.mkdir(parents=True, exist_ok=True)
    try:
        scan, finding = adapt_defect(store, task)
        store.report_progress(task_id, token, 'analyze', '生成防护策略（规则映射或智能体核心算法，可能含 LLM 多轮）')
        item = generate_finding(scan, finding, {}, 72)
        if prepare is not None:
            item = prepare(scan, finding, item)
        if item['generation_status'] == 'failed':
            raise TaskFailure(item['error']['code'] + ': ' + item['error']['message'])
        store.report_progress(task_id, token, 'package', '导出交付包（归档校验、报告与结果清单）')
        private = {**scan, 'revision': task_id, 'created_at': datetime.now(timezone.utc).isoformat(),
                   'findings_count': 1, 'policies': [item], 'warnings': [
                       '输入为上游静态缺陷，未做动态漏洞复现或目标产品加载验证。'],
                   'combined_validation': item['validation']}
        with TemporaryDirectory(prefix='.stage-', dir=parent) as name:
            from pathlib import Path
            staging = Path(name)
            try:
                write_archive(staging / 'package.zip', private)
                with zipfile.ZipFile(staging / 'package.zip') as archive:
                    if archive.testzip() is not None:
                        raise ValueError('corrupt generated package')
                (staging / REPORT_FILENAME).write_text(markdown_report(private), encoding='utf-8', newline='\n')
                result = public_result(item)
                (staging / 'result.json').write_text(json.dumps(result, ensure_ascii=False), encoding='utf-8')
            except Exception as exc:
                raise TaskFailure('EXPORT_FAILED: 无法完整导出防护包，请检查存储或服务日志') from exc
            store.publish(task_id, token, staging, result)
    except TaskFailure as exc:
        store.fail(task_id, str(exc), token)
    except Exception:
        logging.getLogger(__name__).exception('Integration task execution failed: %s', task_id)
        store.fail(task_id, 'EXECUTION_ERROR: 任务执行异常，请检查服务日志', token)
    finally:
        if store.task(task_id)['status'] != 'SUCCESS':
            # Includes files renamed just before a failed database commit.
            shutil.rmtree(parent / 'published', ignore_errors=True)
