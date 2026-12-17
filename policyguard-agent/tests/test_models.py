import json

import pytest

from policyguard_agent.models import Defect, load_defects, normalize_source_path


def test_normalize_path_accepts_backslashes():
    assert normalize_source_path("src\\lib\\app.py") == "src/lib/app.py"
    assert normalize_source_path("./app.py") == "app.py"
    assert normalize_source_path("a//b.py") == "a/b.py"


@pytest.mark.parametrize("raw", ["", " /etc/passwd", "C:\\secret.py", "../escape.py", "a/../../b.py", "a\x00b"])
def test_normalize_path_rejects_escapes(raw):
    with pytest.raises(ValueError):
        normalize_source_path(raw)


def test_defect_aliases_and_payload():
    defect = Defect.from_mapping(
        {"id": "D1", "file": "src\\a.py", "line": "7", "type": "sql_injection", "cwe": "CWE-89"}
    )
    assert defect.defect_id == "D1"
    assert defect.file_path == "src/a.py"
    assert defect.line_num == 7
    assert defect.to_payload()["cweId"] == "CWE-89"


@pytest.mark.parametrize("line", [0, -1, True, "abc", None])
def test_defect_rejects_bad_line(line):
    with pytest.raises(ValueError):
        Defect.from_mapping(
            {"defectId": "D1", "filePath": "a.py", "lineNum": line, "ruleName": "xss"}
        )


def test_load_defects_json_list_and_duplicates(tmp_path):
    path = tmp_path / "defects.json"
    path.write_text(
        json.dumps(
            [
                {"defectId": "A", "filePath": "a.py", "lineNum": 1, "ruleName": "xss"},
                {"defectId": "A", "filePath": "a.py", "lineNum": 1, "ruleName": "xss"},
            ]
        ),
        encoding="utf-8",
    )
    defects = load_defects(path)
    assert [item.defect_id for item in defects] == ["A"]


def test_load_defects_jsonl_and_wrapped(tmp_path):
    jsonl = tmp_path / "defects.jsonl"
    jsonl.write_text(
        "\n".join(
            [
                json.dumps({"defectId": "A", "filePath": "a.py", "lineNum": 1, "ruleName": "xss"}),
                "",
                json.dumps({"defectId": "B", "filePath": "b.py", "lineNum": 2, "ruleName": "rce"}),
            ]
        ),
        encoding="utf-8",
    )
    assert [d.defect_id for d in load_defects(jsonl)] == ["A", "B"]

    wrapped = tmp_path / "wrapped.json"
    wrapped.write_text(
        json.dumps({"defects": [{"defectId": "C", "filePath": "c.py", "lineNum": 3, "ruleName": "ssrf"}]}),
        encoding="utf-8",
    )
    assert [d.defect_id for d in load_defects(wrapped)] == ["C"]
