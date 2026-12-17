from eval.run_scan_eval import summarize


def test_scanner_metrics_do_not_hide_false_positive_or_wrong_location():
    details = [
        {"exact_match": True, "case_classification": "case_tp", "finding_tp": [1], "finding_fp": [], "finding_fn": []},
        {"exact_match": False, "case_classification": "case_fp", "finding_tp": [], "finding_fp": [1], "finding_fn": []},
        {"exact_match": False, "case_classification": "case_tp", "finding_tp": [], "finding_fp": [1], "finding_fn": [1]},
        {"exact_match": True, "case_classification": "case_tn", "finding_tp": [], "finding_fp": [], "finding_fn": []},
    ]
    result = summarize(details)
    assert result["cases"] == 4
    assert result["binary_case_accuracy"] == 0.75
    assert result["exact_case_agreement"] == 0.5
    assert result["finding_precision"] == 0.333333
    assert result["finding_recall"] == 0.5


def test_undefined_metrics_are_not_reported_as_perfect():
    result = summarize([])
    assert result["finding_precision"] is None
    assert result["finding_recall"] is None
    assert result["exact_case_agreement"] is None
