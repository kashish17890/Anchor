
import json
from anchor.models import ScanReport, Status

STATUS_SYMBOL = {
    Status.PASS.value: "[PASS]",
    Status.FAIL.value: "[FAIL]",
    Status.WARN.value: "[WARN]",
    Status.ERROR.value: "[ERR ]",
    Status.SKIPPED.value: "[SKIP]",
}


def to_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def to_text(report: ScanReport) -> str:
    lines = []
    summary = report.summary()
    lines.append(f"Anchor Scan Report - {report.hostname}")
    lines.append(f"Started: {report.started_at.isoformat()}")
    lines.append(f"Hardening Score: {summary['hardening_score']}%  "
                 f"({summary['counts']['PASS']} pass / {summary['counts']['FAIL']} fail / "
                 f"{summary['counts']['WARN']} warn / {summary['counts']['ERROR']} error / "
                 f"{summary['counts']['SKIPPED']} skipped, {summary['total_checks']} total)")
    lines.append("=" * 78)

    by_category = {}
    for r in report.results:
        by_category.setdefault(r.category, []).append(r)

    for category, results in by_category.items():
        lines.append(f"\n{category}")
        lines.append("-" * len(category))
        for r in results:
            symbol = STATUS_SYMBOL[r.status.value]
            lines.append(f"  {symbol} {r.check_id}  {r.title}")
            if r.evidence:
                lines.append(f"         evidence: {r.evidence}")
            if r.status in (Status.FAIL, Status.WARN) and r.remediation:
                fix_note = " (fix applied)" if r.fix_applied else ""
                lines.append(f"         fix: {r.remediation}{fix_note}")
    return "\n".join(lines)


def to_html(report: ScanReport) -> str:
    summary = report.summary()
    color = {"PASS": "#1a7f37", "FAIL": "#cf222e", "WARN": "#9a6700",
             "ERROR": "#6e7781", "SKIPPED": "#6e7781"}

    by_category = {}
    for r in report.results:
        by_category.setdefault(r.category, []).append(r)

    rows = ""
    for category, results in by_category.items():
        rows += f'<tr><td colspan="4" class="cat">{category}</td></tr>'
        for r in results:
            fix_note = "fix applied" if r.fix_applied else (r.remediation if r.remediation else "-")
            rows += f"""
            <tr>
              <td>{r.check_id}</td>
              <td>{r.title}</td>
              <td><span class="badge" style="background:{color[r.status.value]}">{r.status.value}</span></td>
              <td class="evidence">{r.evidence}<br><span class="fix">{fix_note}</span></td>
            </tr>"""

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Anchor Report - {report.hostname}</title>
<style>
body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; background:#f6f8fa; margin:0; padding:24px; color:#1f2328; }}
.container {{ max-width: 900px; margin: 0 auto; background:#fff; border:1px solid #d0d7de; border-radius:8px; padding:24px 32px; }}
h1 {{ margin-top:0; }}
.score {{ font-size: 2.2em; font-weight:700; }}
.summary {{ display:flex; gap:20px; margin: 16px 0 24px; color:#57606a; }}
table {{ width:100%; border-collapse:collapse; font-size: 0.92em; }}
td {{ padding:8px 10px; border-bottom:1px solid #eaeef2; vertical-align:top; }}
.cat {{ background:#f6f8fa; font-weight:700; padding-top:16px; }}
.badge {{ color:#fff; border-radius:12px; padding:2px 10px; font-size:0.8em; font-weight:600; }}
.evidence {{ color:#57606a; }}
.fix {{ color:#9a6700; }}
</style></head>
<body><div class="container">
<h1>Anchor Hardening Report</h1>
<div class="summary">
  <div><div class="score">{summary['hardening_score']}%</div>hardening score</div>
  <div>Host: <b>{report.hostname}</b><br>Scanned: {report.started_at.strftime('%Y-%m-%d %H:%M UTC')}</div>
  <div>{summary['counts']['PASS']} pass &middot; {summary['counts']['FAIL']} fail &middot;
       {summary['counts']['WARN']} warn &middot; {summary['total_checks']} total checks</div>
</div>
<table>{rows}</table>
</div></body></html>"""
