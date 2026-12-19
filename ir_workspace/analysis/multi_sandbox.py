# [ĐỌC CODE] Đối chiếu nhiều sandbox (VirusTotal): chạy từng báo cáo qua pipeline rồi so với nhau.
"""Run every VirusTotal sandbox report of a sample through the pipeline and score a case against them.

Used by the web route and by the dataset script, so both count the same way.
"""
from __future__ import annotations

import os
import threading
from contextlib import contextmanager

from ir_workspace.analysis.sandbox_compare import multi_source_summary

_ENV_LOCK = threading.Lock()


@contextmanager
def deterministic_agents():
    """The comparison only reads evidence-derived fields, so the other sources skip model calls.

    AGENT_PROVIDER is process-wide; the lock keeps two comparisons from interleaving, and the
    previous value is restored even on error.
    """
    with _ENV_LOCK:
        previous = os.environ.get("AGENT_PROVIDER")
        os.environ["AGENT_PROVIDER"] = "rules"
        try:
            yield
        finally:
            if previous is None:
                os.environ.pop("AGENT_PROVIDER", None)
            else:
                os.environ["AGENT_PROVIDER"] = previous


def report_payloads(reports: list[dict]) -> list[dict]:
    """Pipeline payloads for VirusTotal sandbox reports, each tagged virustotal:<sandbox>."""
    from ir_workspace.analysis.analysis_pipeline import run_pipeline
    from ir_workspace.reporting.reporter import _report_payload
    payloads = []
    with deterministic_agents():
        for report in reports:
            sandbox = report["data"]["analysis"]["sandbox"]["sandbox"]
            payloads.append(_report_payload(*run_pipeline(report, {}, source="virustotal:" + sandbox)))
    return payloads


def virustotal_summary(case: dict, hashes: list[str], min_agree: int = 2) -> dict:
    """Fetch the first of `hashes` VirusTotal has sandbox reports for and score the case against them."""
    from ir_workspace.integrations.vt_client import VirusTotalError, fetch_reports
    missing = None
    for value in hashes:
        try:
            reports = fetch_reports(value)
        except VirusTotalError as exc:
            if exc.code not in {"virustotal_not_found", "virustotal_no_behaviour"}:
                raise
            missing = exc
            continue
        summary = multi_source_summary(case, report_payloads(reports), min_agree)
        summary["sandbox_url"] = reports[0]["data"]["analysis"]["sandbox"]["url"]
        summary["virustotal_sha256"] = value
        return summary
    raise missing or VirusTotalError("Hồ sơ không có SHA256 để tra VirusTotal", 400, "invalid_hash")
