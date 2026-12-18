"""Review native taint matches against bounded Servlet response state.

Semgrep supplies the parsed method, response and writer identities. Only local
literal MIME changes and simple writer assignments are resolved here; no Java
source is executed or imported.
"""
import json
import re

from policyguard_engine.type_aliases import JsonDict


def _without_comments(source: str) -> str:
    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/',
                  lambda match: match[0] if match[0].startswith(('"', "'")) else re.sub(r'[^\n]', ' ', match[0]), source)


def valid_html_response(source: str, match: JsonDict) -> bool:
    variables = match.get('extra', {}).get('metavars', {})
    response = variables.get('$RESP', {}).get('abstract_content')
    function = variables.get('$FUNC', {})
    if not response or not function:
        return False
    lines = source.splitlines(keepends=True)
    start = function.get('start', {}).get('line', 1) - 1
    end = match.get('start', {}).get('line', 1) - 1
    column = match.get('start', {}).get('col', 1) - 1
    if not 0 <= start <= end < len(lines):
        return False
    prefix = _without_comments(''.join(lines[start:end]) + lines[end][:column])
    writer = variables.get('$WRITER', {}).get('abstract_content')
    if writer:
        assignments = list(re.finditer(r'(?<![\w$.])' + re.escape(writer) + r'\s*=(?!=)\s*([^;]+);', prefix))
        if not assignments or not re.fullmatch(re.escape(response) + r'\s*\.\s*getWriter\s*\(\s*\)', assignments[-1][1].strip()):
            return False
    literal = r'"(?:\\.|[^"\\])*"'
    calls = re.finditer(r'(?<![\w$.])' + re.escape(response) + r'\s*\.\s*(setContentType|setHeader)\s*\('
                        r'((?:' + literal + r'|[^";\n])*)\)\s*;', prefix)
    html = False
    for call in calls:
        pattern = r'\s*(' + literal + r')\s*' if call[1] == 'setContentType' else r'\s*(' + literal + r')\s*,\s*(' + literal + r')\s*'
        args = re.fullmatch(pattern, call[2])
        if not args:
            continue
        try:
            values = [json.loads(value) for value in args.groups()]
        except ValueError:
            continue
        if call[1] == 'setHeader' and values[0].lower() != 'content-type':
            continue
        mime = values[-1].split(';', 1)[0].strip().lower()
        if mime in {'text/html', 'application/xhtml+xml'}:
            html = True
        else:
            # A conditional non-HTML assignment cannot prove that all paths are
            # non-HTML. Straight-line changes supersede the preceding MIME.
            before = re.sub(literal, '""', prefix[:call.start()])
            depth = before.count('{') - before.count('}')
            statement = before.rsplit(';', 1)[-1].rsplit('\n', 1)[-1]
            if depth <= 1 and not re.search(r'\b(if|for|while)\s*\(', statement):
                html = False
    return html
