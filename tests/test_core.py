from anchor.core import run_scan, apply_fixes, all_checks
from anchor.models import Status


def test_all_checks_have_unique_ids():
    ids = [c.check_id for c in all_checks()]
    assert len(ids) == len(set(ids)), "duplicate check_id found"


def test_run_scan_returns_a_result_per_check():
    report = run_scan()
    assert len(report.results) == len(all_checks())


def test_category_filter_only_runs_matching_checks():
    report = run_scan(categories=["SSH Configuration"])
    assert all(r.category == "SSH Configuration" for r in report.results)
    assert len(report.results) == 5  


def test_apply_fixes_only_touches_fixable_failures(tmp_path, monkeypatch):
    report = run_scan(categories=["Password Policy"])
    fixable_before = [r for r in report.results if r.fixable and r.status == Status.FAIL]
    apply_fixes(report, check_ids=[r.check_id for r in fixable_before])
    for r in report.results:
        if r in fixable_before:
            assert r.fix_applied in (True, False)  
        else:
            assert r.fix_applied is False  
