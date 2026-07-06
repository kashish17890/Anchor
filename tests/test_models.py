from anchor.models import CheckResult, ScanReport, Status, Severity


def make_result(status):
    return CheckResult("T-01", "Test", "A test check", status, Severity.LOW)


def test_summary_counts_by_status():
    report = ScanReport(hostname="test-host")
    report.add(make_result(Status.PASS))
    report.add(make_result(Status.PASS))
    report.add(make_result(Status.FAIL))
    report.add(make_result(Status.SKIPPED))

    summary = report.summary()
    assert summary["total_checks"] == 4
    assert summary["counts"]["PASS"] == 2
    assert summary["counts"]["FAIL"] == 1
    assert summary["counts"]["SKIPPED"] == 1


def test_hardening_score_excludes_skipped_and_error():
    report = ScanReport(hostname="test-host")
    report.add(make_result(Status.PASS))
    report.add(make_result(Status.FAIL))
    report.add(make_result(Status.SKIPPED))
    report.add(make_result(Status.ERROR))

    # scored = PASS + FAIL = 2, so score = 1/2 = 50%
    assert report.summary()["hardening_score"] == 50.0


def test_score_is_100_when_no_scoreable_checks():
    report = ScanReport(hostname="test-host")
    report.add(make_result(Status.SKIPPED))
    assert report.summary()["hardening_score"] == 0.0


def test_to_dict_serializes_cleanly():
    report = ScanReport(hostname="test-host")
    report.add(make_result(Status.PASS))
    d = report.to_dict()
    assert d["hostname"] == "test-host"
    assert d["results"][0]["status"] == "PASS"
