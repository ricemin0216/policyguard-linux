"""Real-engine positive and negative checks for the two reported boundaries."""
from pathlib import Path

import pytest

from policyguard_engine.scanning import discover_core, scan_directory

pytestmark = pytest.mark.skipif(discover_core() is None, reason='Native engine required')
CASES = Path(__file__).resolve().parent / 'data' / 'samples' / 'scanning_cases'


def test_original_java_reflected_xss_is_detected_at_response():
    result = scan_directory(CASES / 'java_gap_reflected_xss')
    assert [(f['file'], f['line'], f['vuln_type'], f['route']) for f in result['findings']] == [
        ('App.java', 5, 'xss', '/hello')]
    assert result['findings'][0]['detection_source'] == 'semgrep'


def test_original_python_crossfile_sql_reports_entry_and_sink():
    result = scan_directory(CASES / 'python_gap_crossfile_sql')
    assert len(result['findings']) == 1
    finding = result['findings'][0]
    assert (finding['file'], finding['line'], finding['route']) == ('app.py', 5, '/users')
    assert finding['related_locations'] == [{'file': 'helper.py', 'line': 2, 'role': 'sql_sink'}]
    assert any('helper.py:2' in step for step in finding['summary_trace'])


def test_python_description_can_reference_actual_sink_without_duplicate():
    result = scan_directory(CASES / 'python_gap_crossfile_sql', {'text': 'helper.py:2 SQL注入'})
    assert len(result['findings']) == 1
    finding = result['findings'][0]
    assert (finding['file'], finding['line'], finding['route']) == ('app.py', 5, '/users')
    assert finding['detection_source'] == 'python-ast-summary+description'
    assert result['description_assistance'] == {'recognized': 1, 'matched': 1, 'added': 0}


@pytest.mark.parametrize('operation', ['write', 'print', 'println', 'append'])
@pytest.mark.parametrize('alias', [False, True])
def test_java_html_response_taint_supports_writer_aliases(tmp_path, operation, alias):
    source = '''class App {
    @GetMapping("/preview")
    void preview(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setContentType("text/html; charset=UTF-8");
        String value = request.getParameter("text");
'''
    if alias:
        source += '        java.io.PrintWriter writer = response.getWriter();\n'
    receiver = 'writer' if alias else 'response.getWriter()'
    source += f'        {receiver}.{operation}("<div>" + value + "</div>");\n    }}\n}}\n'
    sink_line = next(i for i, line in enumerate(source.splitlines(), 1) if f'.{operation}(' in line)
    (tmp_path / 'App.java').write_text(source, encoding='utf-8')
    result = scan_directory(tmp_path)
    assert [(f['vuln_type'], f['line'], f['route']) for f in result['findings']] == [('xss', sink_line, '/preview')]


@pytest.mark.parametrize('expression,mime', [
    ('Encode.forHtml(request.getParameter("text"))', 'text/html'),
    ('org.owasp.encoder.Encode.forHtml(request.getParameter("text"))', 'text/html'),
    ('StringEscapeUtils.escapeHtml4(request.getParameter("text"))', 'text/html'),
    ('HtmlUtils.htmlEscape(request.getParameter("text"))', 'text/html'),
    ('request.getParameter("text")', 'text/plain'),
    ('"constant text"', 'text/html'),
])
def test_java_encoded_plain_text_and_constant_outputs_are_not_flagged(tmp_path, expression, mime):
    source = f'''class App {{
    void preview(HttpServletRequest request, HttpServletResponse response) throws Exception {{
        response.setContentType("{mime}");
        response.getWriter().write({expression});
    }}
}}
'''
    (tmp_path / 'App.java').write_text(source, encoding='utf-8')
    assert scan_directory(tmp_path)['findings'] == []


def test_java_unrelated_writer_is_not_a_response_sink(tmp_path):
    (tmp_path / 'App.java').write_text('''class App {
    void preview(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        java.io.StringWriter writer = new java.io.StringWriter();
        writer.write(request.getParameter("text"));
    }
}
''', encoding='utf-8')
    assert scan_directory(tmp_path)['findings'] == []


def test_python_shared_sql_helper_keeps_both_route_callers(tmp_path):
    (tmp_path / 'app.py').write_text('''from flask import request
import helper as queries
from helper import run_query as search
@app.get("/first")
def first():
    queries.run_query(request.args["id"])
@app.post("/second")
def second():
    search(request.form["id"])
''', encoding='utf-8')
    (tmp_path / 'helper.py').write_text('def run_query(value):\n    cursor.execute("SELECT " + value)\n', encoding='utf-8')
    findings = scan_directory(tmp_path)['findings']
    assert [(f['file'], f['line'], f['route'], f['method']) for f in findings] == [
        ('app.py', 6, '/first', 'GET'), ('app.py', 9, '/second', 'POST')]
    assert all(f['related_locations'] == [{'file': 'helper.py', 'line': 2, 'role': 'sql_sink'}] for f in findings)


def test_python_crossfile_multihop_preserves_all_sink_locations(tmp_path):
    (tmp_path / 'app.py').write_text('''from flask import request
from service import search
@app.get("/search")
def entry():
    search(request.args["name"])
''', encoding='utf-8')
    (tmp_path / 'service.py').write_text('from helper import run_query\ndef search(value):\n    run_query(value)\n', encoding='utf-8')
    (tmp_path / 'helper.py').write_text('def run_query(value):\n    cursor.execute("SELECT " + value)\n    cursor.execute("DELETE " + value)\n', encoding='utf-8')
    findings = scan_directory(tmp_path)['findings']
    assert len(findings) == 1
    assert (findings[0]['file'], findings[0]['line'], findings[0]['route']) == ('app.py', 5, '/search')
    assert findings[0]['related_locations'] == [
        {'file': 'helper.py', 'line': 2, 'role': 'sql_sink'}, {'file': 'helper.py', 'line': 3, 'role': 'sql_sink'}]
    assert any('service.py:3' in step for step in findings[0]['summary_trace'])


@pytest.mark.parametrize('query,argument', [
    ('cursor.execute("SELECT " + value)', 'int(request.args["id"])'),
    ('cursor.execute("SELECT ?", (value,))', 'request.args["id"]'),
    ('cursor.execute("SELECT " + value)', '"constant"'),
])
def test_python_safe_calls_to_imported_helper_are_not_flagged(tmp_path, query, argument):
    (tmp_path / 'app.py').write_text(f'from flask import request\nfrom helper import run_query\ndef entry():\n    run_query({argument})\n', encoding='utf-8')
    (tmp_path / 'helper.py').write_text(f'def run_query(value):\n    {query}\n', encoding='utf-8')
    assert scan_directory(tmp_path)['findings'] == []
