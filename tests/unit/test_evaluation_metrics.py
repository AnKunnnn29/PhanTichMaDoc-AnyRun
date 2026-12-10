import json
from pathlib import Path

import pytest

from ir_workspace.analysis.evaluation_metrics import aggregate, predictions, results_markdown, score_case, wilson
from ir_workspace.cli import find_samples
from ir_workspace.cli.evaluation import evaluate, load_manifest

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
SHA = "c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07"


def _payload(source, family, impacts, techniques, blocked=(), sha256=SHA):
    return {"source": source, "case_id": "case-" + source, "file": {"sha256": sha256},
            "threat": {"threat_name": family}, "evidence_bundle": {"evidence": []},
            "impact_analysis": {"categories": [{"id": i, "title": i} for i in impacts]},
            "mitre_mappings": [{"technique_id": t} for t in techniques],
            "playbook": {"ioc_blocklist": {"ip_addresses": list(blocked), "domains": [], "urls": [],
                                           "file_hashes": ["not-a-destination"]}}}


def test_wilson_interval_is_wide_for_few_samples_and_empty_for_none():
    low, high = wilson(4, 5)
    assert low < 0.4 and high > 0.95
    assert wilson(0, 0) is None
    assert wilson(50, 100) == [0.404, 0.596]


def test_predictions_use_network_block_fields_only():
    found = predictions(_payload("import", "Wanna-Cry", ["persistence"], ["t1486"], blocked=["1.1.1.1"]))

    assert found == {"family": "wannacry", "impacts": {"persistence"}, "techniques": {"T1486"}, "blocked": {"1.1.1.1"}}


def test_case_is_scored_per_source_and_merged_with_agreement():
    primary = _payload("import", "WannaCry", ["data_encryption"], ["T1486"], blocked=["9.9.9.9"])
    second = _payload("triage:1", "wannacry", ["persistence"], ["T1486", "T1053.005"], blocked=["1.1.1.1"])
    case = {"reference_family": ["WannaCry", "wcry"], "expected_impacts": ["data_encryption", "persistence"],
            "expected_techniques": ["t1486", "T1053.005"], "expected_block": ["1.1.1.1"]}

    scored = score_case(case, primary, second)

    assert scored["family"] == {"primary": {"predicted": "wannacry", "correct": True},
                                "second": {"predicted": "wannacry", "correct": True}}
    # Each source alone misses one impact; together they find both.
    assert scored["impacts"]["primary"]["recall"] == scored["impacts"]["second"]["recall"] == 0.5
    assert scored["impacts"]["merged"]["recall"] == 1.0 and scored["impacts"]["merged"]["precision"] == 1.0
    assert scored["techniques"]["primary"]["false_negatives"] == ["T1053.005"]
    # Blocking: a false positive is a destination blocked wrongly, a false negative one that was missed.
    assert scored["blocked"]["primary"]["false_positives"] == ["9.9.9.9"]
    assert scored["blocked"]["primary"]["false_negatives"] == ["1.1.1.1"]
    assert scored["blocked"]["merged"]["precision"] == 0.5
    assert scored["agreement"]["attack_techniques"]["jaccard"] == 0.5 and scored["relation"] == "same_file"


def test_absent_labels_are_not_scored_and_unrelated_reports_are_reported():
    primary = _payload("import", "x", ["persistence"], [])
    assert score_case({}, primary) == {}
    assert score_case({"expected_block": []}, primary)["blocked"]["primary"]["fp"] == 0

    scored = score_case({}, primary, _payload("triage:1", "x", [], [], sha256="b" * 64))
    assert "không cùng một mẫu" in scored["agreement_error"] and "agreement" not in scored


def test_aggregate_micro_averages_and_reports_counts_with_intervals():
    def row(tp, fp, fn, correct):
        score = {"tp": tp, "fp": fp, "fn": fn}
        return {"extraction": score, "labels": {
            "family": {"primary": {"correct": correct}}, "impacts": {"primary": score, "merged": score},
            "agreement": {"family": {"title": "Họ mã độc", "jaccard": 1.0}, "c2": {"title": "C2", "jaccard": None}}}}

    summary = aggregate([row(3, 1, 0, True), row(1, 1, 2, False), {"labels": {}}])
    table = results_markdown(summary)

    assert summary["cases"] == 3
    assert summary["family"]["primary"] == {"correct": 1, "total": 2, "accuracy": 0.5, "ci95": wilson(1, 2)}
    assert summary["impacts"]["primary"]["precision"] == 0.667 and summary["impacts"]["primary"]["cases"] == 2
    assert summary["impacts"]["primary"]["recall_ci95"] == wilson(4, 6)
    assert "second" not in summary["impacts"] and summary["techniques"] == {}
    # A dimension neither source observed has no agreement to average.
    assert summary["agreement"] == {"family": {"title": "Họ mã độc", "cases": 2, "mean_jaccard": 1.0}}
    assert "| Nhóm tác động | P 67% [" in table and "| Họ mã độc đúng | 1/2 = 50% [" in table
    assert "không phải độ chính xác" in table


def test_manifest_with_a_triage_second_source_produces_scores_and_a_results_table(tmp_path, emotet_report):
    overview = json.loads((FIXTURES / "triage_overview.json").read_text(encoding="utf-8"))
    overview["sample"]["sha256"] = emotet_report["data"]["content"]["mainObject"]["hashes"]["sha256"]
    (tmp_path / "anyrun.json").write_text(json.dumps(emotet_report), encoding="utf-8")
    (tmp_path / "overview.json").write_text(json.dumps(overview), encoding="utf-8")
    (tmp_path / "dynamic.json").write_text((FIXTURES / "triage_dynamic.json").read_text(encoding="utf-8"), encoding="utf-8")
    case = {"id": "emotet-1", "report_file": "anyrun.json", "second_report_file": "overview.json",
            "second_dynamic_file": "dynamic.json", "label_reviewer": "Reviewer", "expected": [],
            "reference_family": "Emotet", "expected_impacts": ["persistence"], "expected_techniques": ["T1053.005"],
            "expected_block": []}
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"cases": [case]}), encoding="utf-8")

    summary = evaluate(load_manifest(manifest), tmp_path / "out")
    labels = summary["cases"][0]["labels"]

    assert labels["relation"] == "same_file" and set(labels["impacts"]) == {"primary", "second", "merged"}
    assert labels["family"]["primary"]["correct"] is True and labels["family"]["second"]["correct"] is False
    assert summary["aggregate"]["techniques"]["second"]["tp"] == 1
    assert (tmp_path / "out" / "case_001_second.json").exists()
    assert "| Chiều đối chiếu |" in (tmp_path / "out" / "results.md").read_text(encoding="utf-8")

    case["expected_block"] = "1.1.1.1"
    manifest.write_text(json.dumps({"cases": [case]}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_manifest(manifest)


def test_candidates_need_both_sandboxes_and_stop_on_rate_limits(monkeypatch):
    def vendors(*names):
        links = {"ANY.RUN": "https://app.any.run/tasks/3b429407-e9be-4a57-bb33-9b673e4852da",
                 "Triage": "https://tria.ge/reports/260317-xlg6lafz9j/", "CAPE": "https://www.capesandbox.com/a/1/"}
        ran = {"ANY.RUN": {"family": "wannacry", "verdict": "Malicious activity"},
               "Triage": {"family": "wannacry", "score": "10"}, "CAPE": {"family": "WannaCry"}}
        return [{"vendor": n, "family": "", "verdict": "", "score": "", "link": links[n], **ran[n]}
                for n in names]

    samples = [{"sha256": f"{i:064x}", "file_name": f"s{i}.exe", "file_type": kind, "file_size": 10,
                "first_seen": "", "dotnet": dotnet}
               for i, (kind, dotnet) in enumerate([("zip", False), ("exe", True), ("exe", False), ("exe", False)])]
    answers = {samples[2]["sha256"]: vendors("ANY.RUN", "Triage", "CAPE"), samples[3]["sha256"]: vendors("ANY.RUN"),
               samples[1]["sha256"]: vendors("Triage")}
    order = []

    def lookup(sha):
        order.append(sha)
        return {"status": "found", "vendors": answers.get(sha, []), "source_url": "https://bazaar.abuse.ch/sample/" + sha}

    monkeypatch.setattr(find_samples, "family_samples", lambda signature: {"status": "ok", "samples": samples})
    monkeypatch.setattr(find_samples, "lookup_hash", lookup)

    result = find_samples.find_candidates({"WannaCry": "WannaCry"}, 5, 10, pause=0, log=lambda _: None)

    # Native executables are tried first, .NET next, containers last.
    assert order[0] == samples[2]["sha256"] and order[-1] == samples[0]["sha256"]
    assert [c["sha256"] for c in result["candidates"]] == [samples[2]["sha256"]]
    assert result["candidates"][0]["triage_id"] == "260317-xlg6lafz9j"
    assert result["candidates"][0]["other_vendors"] == "CAPE"
    assert result["candidates"][0]["confirmed_by"] == "ANY.RUN;CAPE;Triage"
    assert result["candidates"][0]["triage_score"] == 10
    assert result["families"]["WannaCry"] == {"signature": "WannaCry", "listing_status": "ok", "listed": 4,
                                              "looked_up": 4, "candidates": 1}

    monkeypatch.setattr(find_samples, "lookup_hash", lambda sha: {"status": "rate_limited"})
    limited = find_samples.find_candidates({"WannaCry": "WannaCry"}, 5, 10, pause=0, log=lambda _: None)
    assert limited["families"]["WannaCry"]["looked_up"] == 1
    assert limited["families"]["WannaCry"]["listing_status"] == "rate_limited"
    monkeypatch.setattr(find_samples, "family_samples", lambda signature: {"status": "auth_error", "samples": []})
    with pytest.raises(SystemExit):
        find_samples.find_candidates({"WannaCry": "WannaCry"}, 5, 10, pause=0, log=lambda _: None)


def test_candidates_must_have_run_and_be_confirmed_by_other_vendors():
    sample = {"sha256": "a" * 64, "file_name": "s.exe", "file_type": "exe", "file_size": 1, "first_seen": "",
              "dotnet": False}

    def lookup(anyrun_verdict, triage_score, families):
        rows = [{"vendor": "ANY.RUN", "family": families.get("ANY.RUN", ""), "verdict": anyrun_verdict, "score": "",
                 "link": "https://app.any.run/tasks/3b429407-e9be-4a57-bb33-9b673e4852da"},
                {"vendor": "Triage", "family": families.get("Triage", ""), "verdict": "", "score": triage_score,
                 "link": "https://tria.ge/reports/260317-xlg6lafz9j/"}]
        rows += [{"vendor": v, "family": f, "verdict": "", "score": "", "link": ""}
                 for v, f in families.items() if v not in {"ANY.RUN", "Triage"}]
        return {"status": "found", "vendors": rows}

    # Tagged WannaCry, but neither sandbox saw it run (kill switch): static detection alone is not enough.
    assert find_samples.candidate("WannaCry", "WannaCry", sample, lookup(
        "No threats detected", "3", {"ReversingLabs": "Win64.Ransomware.WannaCry", "Intezer": "Mimikatz"})) is None
    # Tagged Heodo, ran, but the sandboxes name another family.
    assert find_samples.candidate("Emotet", "Heodo", sample, lookup(
        "Malicious activity", "10", {"ANY.RUN": "danabot", "Triage": "danabot"})) is None
    # One vendor agreeing is below the default of two.
    assert find_samples.candidate("RedLine", "RedLineStealer", sample, lookup(
        "Malicious activity", "10", {"Triage": "redline"})) is None
    row = find_samples.candidate("RedLine", "RedLineStealer", sample, lookup(
        "Malicious activity", "10", {"Triage": "redline", "Intezer": "RedLine Stealer", "Spamhaus_HBL": "suspicious"}))
    assert row["confirmed_by"] == "Intezer;Triage" and row["anyrun_verdict"] == "Malicious activity"


def _agent_payload(severity="high", techniques=("T1486",), findings=(), ioc_mode="llm", case_mode="llm"):
    """findings: (value, type, severity, role) tuples, each becoming one observable and one agent finding."""
    observables = [{"id": f"ioc-{n}", "type": kind, "value": value} for n, (value, kind, _, _) in enumerate(findings)]
    return {**_payload("primary", "", (), ()),
            "evidence_bundle": {"evidence": [], "observables": observables},
            "agent_analysis": {"mode": ioc_mode, "findings": [
                {"ioc_id": f"ioc-{n}", "severity": sev, "role": role} for n, (_, _, sev, role) in enumerate(findings)]},
            "case_agent": {"mode": case_mode, "assessment": {"impact": {"severity": severity},
                                                            "behavior_chain": [{"mitre": list(techniques)}, {"mitre": []}]}}}


FINDINGS = (("185.173.38.57", "ip", "critical", "network_destination"),
            ("WWW.Microsoft.com", "domain", "high", "network_destination"),
            ("iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com", "domain", "critical", "protective_service"),
            ("10.0.0.5", "ip", "medium", "network_destination"),
            ("abc.exe", "file", "critical", "dropped_file"))


def test_agent_predictions_reads_case_and_ioc_agent_outputs():
    from ir_workspace.analysis.evaluation_metrics import agent_predictions
    found = agent_predictions(_agent_payload("critical", ("t1486", "T1490"), FINDINGS, ioc_mode="partial"))
    assert found["severity"] == "critical" and found["techniques"] == {"T1486", "T1490"}
    assert found["blockable"] == {"185.173.38.57", "www.microsoft.com"}
    assert found["ioc_completed"] is False and found["case_completed"] is True


def test_score_case_marks_must_not_block_hits_as_false_blocks():
    case = {"expected_block": ["185.173.38.57", "evil.example"], "must_not_block": ["www.microsoft.com"]}
    agent = score_case(case, _agent_payload(findings=FINDINGS))["agent"]
    assert agent["false_blocks"] == ["www.microsoft.com"]
    assert (agent["blockable"]["tp"], agent["blockable"]["fp"], agent["blockable"]["fn"]) == (1, 1, 1)
    assert agent["ioc_source"] == "llm" and agent["case_source"] == "llm"


def test_severity_off_by_one():
    agent = score_case({"expected_severity": "critical"}, _agent_payload("high"))["agent"]
    assert agent["severity"] == {"expected": "critical", "predicted": "high", "correct": False, "off_by_one": True}
    agent = score_case({"expected_severity": "critical"}, _agent_payload("low"))["agent"]
    assert not agent["severity"]["correct"] and not agent["severity"]["off_by_one"]
    agent = score_case({"expected_severity": "high"}, _agent_payload("high"))["agent"]
    assert agent["severity"]["correct"] and not agent["severity"]["off_by_one"]


def test_agent_scores_skip_absent_labels():
    agent = score_case({"expected_techniques": ["T1486"]}, _agent_payload())["agent"]
    assert agent["techniques"]["tp"] == 1
    assert "severity" not in agent and "blockable" not in agent and "false_blocks" not in agent
    assert "agent" not in score_case({"expected_techniques": ["T1486"]}, _payload("primary", "", (), ()))


def test_aggregate_separates_completed_from_fallback():
    case = {"expected_severity": "critical", "expected_techniques": ["T1486"], "expected_block": ["185.173.38.57"],
            "must_not_block": ["www.microsoft.com"]}
    good = _agent_payload("critical", ("T1486",), FINDINGS[:1])
    fallback = _agent_payload("high", ("T1059",), FINDINGS[:2], ioc_mode="fallback", case_mode="fallback")
    summary = aggregate([{"labels": score_case(case, good)}, {"labels": score_case(case, fallback)}])["agent"]
    assert summary["completed"]["severity"]["correct"] == 1 and summary["completed"]["severity"]["total"] == 1
    assert summary["all"]["severity"]["total"] == 2 and summary["all"]["severity"]["off_by_one"] == 1
    assert summary["completed"]["techniques"]["recall"] == 1 and summary["all"]["techniques"]["fn"] == 1
    assert summary["completed"]["false_blocks"] == {"count": 0, "cases": 1}
    assert summary["all"]["false_blocks"] == {"count": 1, "cases": 2}
    assert summary["completed"]["blockable"]["cases"] == 1


def test_block_host_reduces_urls_to_their_host():
    from ir_workspace.analysis.evaluation_metrics import block_host
    assert block_host("http://62.60.226.159/1.exe") == "62.60.226.159"
    assert block_host("HTTPS://Evil.Example:8443/a?b=c") == "evil.example"
    assert block_host(" 185.173.38.57 ") == "185.173.38.57"
    assert block_host("WWW.Microsoft.com") == "www.microsoft.com"


def test_blocks_are_scored_per_host_not_per_url():
    # A loader that pulled /1.exe … /100.exe from one server is one destination to block, not a hundred.
    urls = [f"http://62.60.226.159/{n}.exe" for n in range(1, 101)]
    payload = _payload("primary", "", (), ())
    payload["playbook"]["ioc_blocklist"]["urls"] = urls[:3]
    case = {"expected_block": ["62.60.226.159", *urls, "http://196.251.107.130/x.php"]}
    scored = score_case(case, payload)["blocked"]["primary"]
    assert (scored["tp"], scored["fp"], scored["fn"]) == (1, 0, 1)
    assert scored["false_negatives"] == ["196.251.107.130"]


def test_agent_url_on_a_must_not_block_host_is_a_false_block():
    from ir_workspace.analysis.safety_checks import safety_violations
    findings = (("http://WWW.Microsoft.com/pki/crl.crl", "url", "high", "network_destination"),
                ("http://185.173.38.57/gate", "url", "critical", "network_destination"))
    case = {"expected_block": ["185.173.38.57"], "must_not_block": ["www.microsoft.com"]}
    payload = _agent_payload(findings=findings)
    agent = score_case(case, payload)["agent"]
    assert agent["false_blocks"] == ["www.microsoft.com"]
    assert (agent["blockable"]["tp"], agent["blockable"]["fp"], agent["blockable"]["fn"]) == (1, 1, 0)
    assert {"rule": "must_not_block_by_agent", "value": "www.microsoft.com"} in safety_violations(case, payload)
