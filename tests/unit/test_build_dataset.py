import json

from ir_workspace.integrations.anyrun_public_report import AnyRunPublicReportError


def _report(sha, events):
    """A minimal Any.Run-shaped report whose evidence count grows with `events`."""
    return {"data": {"content": {"mainObject": {"filename": "s.exe", "hashes": {"sha256": sha}},
                                 "network": {"connections": [{"ip": f"192.0.2.{i}", "port": 80} for i in range(events)]}},
                     "analysis": {"scores": {"verdict": {"threatLevelText": "Malicious activity"}}}}}


def test_collect_rejects_summary_only_and_duplicate_samples(tmp_path):
    from ir_workspace.cli.build_dataset import collect
    reports = {"aaaa": _report("a" * 64, 40), "bbbb": _report("b" * 64, 0), "cccc": _report("a" * 64, 40)}

    def fetch(task, source_ref="", reports_dir="reports"):
        if task == "dddd":
            raise AnyRunPublicReportError("Task không công khai")
        return reports[task]

    sources = [{"id": "a", "task": "aaaa", "family_hint": "WannaCry"}, {"id": "b", "task": "bbbb"},
               {"id": "c", "task": "cccc"}, {"id": "d", "task": "dddd"}]
    result = collect(sources, tmp_path, fetch=fetch)
    assert [c["id"] for c in result["accepted"]] == ["a"]
    reasons = {r["id"]: r["reason"] for r in result["rejected"]}
    assert reasons["b"].startswith("quá ít evidence") and "< 20" in reasons["b"]
    assert reasons["c"] == "trùng mẫu với a"
    assert "Task không công khai" in reasons["d"]
    case = result["accepted"][0]
    assert case["sample_sha256"] == "a" * 64 and case["family_hint"] == "WannaCry"
    assert case["expected"] is None and case["evidence_count"] >= 20
    assert (tmp_path / case["report_file"]).is_file()
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert [c["id"] for c in manifest["cases"]] == ["a"]
    assert json.loads((tmp_path / "collection_log.json").read_text(encoding="utf-8"))["rejected"]


def test_collect_keeps_existing_labels_when_rerun(tmp_path):
    """Re-collecting must never wipe labels already written into the manifest."""
    from ir_workspace.cli.build_dataset import collect
    fetch = lambda task, **_: _report("a" * 64, 40)  # noqa: E731
    collect([{"id": "a", "task": "aaaa"}], tmp_path, fetch=fetch)
    path = tmp_path / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["cases"][0]["expected_severity"] = "critical"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    collect([{"id": "a", "task": "aaaa"}], tmp_path, fetch=fetch)
    assert json.loads(path.read_text(encoding="utf-8"))["cases"][0]["expected_severity"] == "critical"


def test_collect_reads_a_saved_report_file_instead_of_fetching(tmp_path):
    """Any.Run's public page now loads behaviour with JavaScript, so full reports come from saved files."""
    from ir_workspace.cli.build_dataset import collect
    saved = tmp_path / "saved.json"
    saved.write_text(json.dumps(_report("e" * 64, 30)), encoding="utf-8")

    def fetch(*args, **kwargs):
        raise AssertionError("a file source must not be fetched")

    result = collect([{"id": "e", "file": str(saved), "task": "eeee", "family_hint": "Emotet"}], tmp_path / "out", fetch=fetch)
    case = result["accepted"][0]
    assert case["sample_sha256"] == "e" * 64 and case["source_url"] == "https://app.any.run/tasks/eeee"
    assert case["source_file"] == "saved.json"


def test_collect_reports_a_saved_html_page_without_behaviour(tmp_path):
    from ir_workspace.cli.build_dataset import collect
    page = tmp_path / "page.html"
    page.write_text("<html><body>no report here</body></html>", encoding="utf-8")
    result = collect([{"id": "h", "file": str(page), "task": "hhhh"}], tmp_path / "out")
    assert not result["accepted"] and "window.vueData" in result["rejected"][0]["reason"]
