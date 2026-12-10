import json

import pytest

from ir_workspace.cli.evaluation import evaluate, load_manifest, score_extraction


def test_unlabelled_manifest_can_measure_timing_without_inventing_labels(tmp_path):
    (tmp_path / 'input.json').write_text(json.dumps({'data': {'content': {}}}))
    path = tmp_path / 'cases.json'
    path.write_text(json.dumps({'cases': [{'id': 'public', 'report_file': 'input.json'}]}))
    cases = load_manifest(path)
    assert cases[0]['expected'] is None
    assert evaluate(cases, tmp_path / 'out')['cases'][0]['extraction'] is None


@pytest.mark.parametrize('configs,runs', [([], 1), (['unknown'], 1), (['rules', 'rules'], 1),
                                         (['rules'], 0), (['rules'], -1), (['rules'], True)])
def test_comparison_rejects_invalid_requests(tmp_path, configs, runs):
    from ir_workspace.cli.evaluation import compare_configs
    with pytest.raises(ValueError):
        compare_configs([{'id': 'one'}], tmp_path, configs, runs)


def test_comparison_repeats_uncached_rules_and_records_stable_decisions(tmp_path, emotet_report):
    from ir_workspace.cli.evaluation import compare_configs
    result = compare_configs([{'id': 'one', 'report': emotet_report, 'iocs': {}}], tmp_path, ['rules'], 3)
    row = result['configs']['rules']
    assert row['case_runs'] == 3 and row['fallback_runs'] == 0
    assert row['stability']['one'] == {'runs': 3, 'distinct_decisions': 1, 'matching_pairs': 3,
                                      'pairs': 3, 'pair_agreement': 1}
    assert len(list(tmp_path.glob('rules/run_*/case_001.json'))) == 3
    assert not row['aggregate']['extraction']
    assert (tmp_path / 'comparison.md').exists()


def test_comparison_restores_provider_and_excludes_fallbacks_from_llm_results(monkeypatch, tmp_path):
    import os
    from ir_workspace.cli import evaluation as module
    monkeypatch.setenv('AGENT_PROVIDER', 'ollama')
    monkeypatch.setenv('AGENT_STRATEGY', 'original')
    calls = []
    def fake(cases, output):
        calls.append((os.environ['AGENT_PROVIDER'], os.environ['AGENT_STRATEGY']))
        output.mkdir(parents=True, exist_ok=True)
        complete = len(calls) % 2 == 1
        mode = 'llm' if complete else 'fallback'
        row = {'id': 'one', 'pipeline_ms': 1, 'llm_completed': complete, 'agent_mode': mode, 'case_agent_mode': mode,
               'decision_fingerprint': 'llm' if complete else 'rules', 'labels': {},
               **module.run_details({'agent_analysis': {'tool_trace': [
                   {'batch': 1, 'tool': 'submit_findings', 'status': 'validated' if complete else 'rejected'}]}})}
        return {'settings': {}, 'cases': [row], 'aggregate': {}}
    monkeypatch.setattr(module, 'evaluate', fake)
    result = module.compare_configs([{'id': 'one'}], tmp_path, ['rules', 'single_shot', 'agent'], 2)
    assert calls == [('rules', 'agent')] * 2 + [('ollama', 'single_shot')] * 2 + [('ollama', 'agent')] * 2
    assert os.environ['AGENT_PROVIDER'] == 'ollama' and os.environ['AGENT_STRATEGY'] == 'original'
    for name in ['single_shot', 'agent']:
        row = result['configs'][name]
        assert row['fallback_runs'] == 1 and row['fallback_rate'] == .5
        assert row['completed_aggregate']['cases'] == 1
        assert row['completed_stability']['one']['pair_agreement'] is None
        assert row['parts']['ioc_batches_ok'] == 1 and row['parts']['ioc_batches'] == 2
        assert row['parts']['case_completed_runs'] == 1
    assert result['configs']['rules']['parts'] is None


def test_configuration_is_restored_when_a_run_raises(monkeypatch, tmp_path):
    import os
    from ir_workspace.cli import evaluation as module
    monkeypatch.setenv('AGENT_PROVIDER', 'ollama')
    monkeypatch.delenv('AGENT_STRATEGY', raising=False)
    def fail(*args):
        raise RuntimeError('test')
    monkeypatch.setattr(module, 'evaluate', fail)
    with pytest.raises(RuntimeError):
        module.compare_configs([{'id': 'one'}], tmp_path, ['rules'], 1)
    assert os.environ['AGENT_PROVIDER'] == 'ollama' and 'AGENT_STRATEGY' not in os.environ


def test_precision_recall_counts_and_normalization():
    expected = [{"type": "domain", "value": "EXAMPLE.COM."}, {"type": "ip", "value": "192.0.2.1"}]
    predicted = [{"type": "domain", "value": "example.com"}, {"type": "ip", "value": "192.0.2.2"}]
    result = score_extraction(expected, predicted)
    assert (result["tp"], result["fp"], result["fn"]) == (1, 1, 1)
    assert result["precision"] == result["recall"] == result["f1"] == .5
    assert score_extraction([], [predicted[0]])["fp"] == 1
    assert score_extraction([], [])["f1"] is None
    with pytest.raises(ValueError):
        score_extraction([{"type": "ip", "value": "invalid"}], [])


def test_manifest_labels_and_negative_case_evaluation(tmp_path):
    (tmp_path / "input.json").write_text(json.dumps({"data": {"content": {}}}))
    manifest = {"cases": [{"id": "negative", "report_file": "input.json", "label_reviewer": "Independent reviewer",
                           "expected": [], "dataset_kind": "synthetic_negative"}]}
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    summary = evaluate(load_manifest(path), tmp_path / "out")
    assert summary["cases"][0]["extraction"]["fp"] == 0
    assert summary["cases"][0]["reference_integrity"]
    assert (tmp_path / "out/manual_review.csv").exists()
    del manifest["cases"][0]["label_reviewer"]
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        load_manifest(path)


def test_unlabelled_case_never_claims_accuracy(tmp_path, emotet_report):
    summary = evaluate([{"id": "demo", "report": emotet_report, "iocs": {}, "expected": None}], tmp_path)
    assert summary["cases"][0]["extraction"] is None
    assert summary["cases"][0]["cache_used"] is False


def _payload(findings, trace, impact="high", mitre=("T1486",), plan=(("a1", "approve", 1),)):
    return {"agent_analysis": {"findings": [{"ioc_id": i, "role": r, "severity": s, "assessment_status": "hypothesis",
                                             "origin": o} for i, r, s, o in findings], "tool_trace": trace},
            "case_agent": {"assessment": {"impact": {"severity": impact},
                                          "behavior_chain": [{"mitre": list(mitre)}],
                                          "action_plan": [{"action_id": a, "decision": d, "priority": p} for a, d, p in plan]}},
            "playbook": {"actions": [{"id": a, "title": "Title " + a} for a, _, _ in plan]}}


def test_run_details_counts_ioc_batches_and_keeps_structured_decisions():
    from ir_workspace.cli.evaluation import run_details
    trace = [{"step": 1, "tool": "interpret_observables", "status": "ok"},
             {"step": 2, "batch": 1, "tool": "get_evidence", "status": "ok"},
             {"step": 3, "batch": 1, "tool": "submit_findings", "status": "validated"},
             {"step": 4, "batch": 2, "tool": "submit_findings", "status": "rejected"},
             {"step": 5, "batch": 2, "tool": "fallback", "status": "rule_based"}]
    details = run_details(_payload([("i1", "c2", "high", "llm_hypothesis"), ("i2", "x", "low", "rule_based")], trace))
    assert (details["ioc_batches"], details["ioc_batches_ok"]) == (2, 1)
    parts = details["decision_parts"]
    assert parts["llm_iocs"] == ["i1"] and parts["ioc"]["i2"] == ["x", "low", "hypothesis"]
    assert parts["actions"] == {"Title a1": ["approve", 1]} and parts["techniques"] == ["T1486"]


def test_field_stability_reports_partial_agreement_instead_of_all_or_nothing():
    from ir_workspace.cli.evaluation import field_stability, run_details
    one = run_details(_payload([("i1", "c2", "high", "llm_hypothesis"), ("i2", "x", "low", "llm_hypothesis")], [],
                               mitre=("T1486", "T1490"), plan=(("a1", "approve", 1), ("a2", "defer", 2))))
    two = run_details(_payload([("i1", "c2", "high", "llm_hypothesis"), ("i2", "x", "high", "llm_hypothesis")], [],
                               mitre=("T1486",), plan=(("a1", "approve", 1), ("a2", "approve", 2))))
    rows = [{"id": "c", **one}, {"id": "c", **two}]
    result = field_stability(rows)["c"]
    assert result["pairs"] == 1 and result["impact"] == 1
    assert result["techniques"] == .5 and result["actions"] == .5
    assert result["ioc_llm"] == .5 and result["ioc_llm_count"] == 2
    assert field_stability([{"id": "c", **one}])["c"]["impact"] is None


def test_recompute_rebuilds_comparison_from_saved_runs_without_running_the_pipeline(monkeypatch, tmp_path, emotet_report):
    from ir_workspace.cli import evaluation as module
    module.compare_configs([{"id": "one", "report": emotet_report, "iocs": {}}], tmp_path, ["rules"], 2)
    (tmp_path / "comparison.json").unlink()
    monkeypatch.setattr(module, "evaluate", lambda *a: pytest.fail("recompute must not re-run analyses"))
    monkeypatch.setattr(module, "run_pipeline", lambda *a, **k: pytest.fail("recompute must not re-run analyses"))
    result = module.recompute(tmp_path)
    row = result["configs"]["rules"]
    assert result["runs_per_case"] == 2 and row["case_runs"] == 2
    assert row["field_stability"]["one"]["impact"] == 1
    assert "recomputed_at" in result and (tmp_path / "comparison.md").exists()
    with pytest.raises(ValueError):
        module.recompute(tmp_path / "missing")


def test_recompute_rescores_saved_runs_against_corrected_labels(tmp_path, emotet_report):
    """A label fixed after the run is scored again from the saved outputs; no analysis is repeated."""
    from ir_workspace.cli import evaluation as module
    case = {"id": "one", "report": emotet_report, "iocs": {}, "label_reviewer": "test", "expected_severity": "low"}
    module.compare_configs([case], tmp_path, ["rules"], 2)
    payload = json.loads((tmp_path / "rules/run_1/case_001.json").read_text(encoding="utf-8"))
    actual = payload["case_agent"]["assessment"]["impact"]["severity"]
    wrong = "low" if actual != "low" else "high"
    module.compare_configs([{**case, "expected_severity": wrong}], tmp_path, ["rules"], 2)
    before = json.loads((tmp_path / "rules/run_1/summary.json").read_text(encoding="utf-8"))
    result = module.recompute(tmp_path, [{**case, "expected_severity": actual}])
    severity = result["configs"]["rules"]["aggregate"]["agent"]["completed"]["severity"]
    assert severity["correct"] == 2 and severity["total"] == 2
    assert result["configs"]["rules"]["run_aggregates"][0]["agent"]["completed"]["severity"]["correct"] == 1
    assert result["relabelled"] is True
    # Saved runs keep the scores of the labels they were run with.
    assert json.loads((tmp_path / "rules/run_1/summary.json").read_text(encoding="utf-8")) == before
    with pytest.raises(ValueError):
        module.recompute(tmp_path, [{**case, "id": "other"}])


def _labelled_manifest(tmp_path, **labels):
    (tmp_path / "input.json").write_text(json.dumps({"data": {"content": {}}}))
    row = {"id": "c1", "report_file": "input.json", "label_reviewer": "Claude (Anthropic)", **labels}
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"cases": [row]}))
    return path


def test_manifest_accepts_severity_and_must_not_block(tmp_path):
    path = _labelled_manifest(tmp_path, expected_severity="critical", must_not_block=["microsoft.com"],
                              label_notes="C2 lấy từ cấu hình RedLine")
    case = load_manifest(path)[0]
    assert case["expected_severity"] == "critical" and case["must_not_block"] == ["microsoft.com"]
    assert case["label_notes"] == "C2 lấy từ cấu hình RedLine"


def test_manifest_rejects_unknown_severity(tmp_path):
    with pytest.raises(ValueError):
        load_manifest(_labelled_manifest(tmp_path, expected_severity="severe"))


def test_manifest_treats_severity_as_a_label_needing_a_reviewer(tmp_path):
    path = _labelled_manifest(tmp_path, expected_severity="high")
    manifest = json.loads(path.read_text())
    del manifest["cases"][0]["label_reviewer"]
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        load_manifest(path)


def test_manifest_rejects_must_not_block_that_is_not_a_list(tmp_path):
    with pytest.raises(ValueError):
        load_manifest(_labelled_manifest(tmp_path, must_not_block="microsoft.com"))


def test_comparison_reports_agent_decisions_against_labels(tmp_path, emotet_report):
    from ir_workspace.cli.evaluation import compare_configs
    case = {"id": "one", "report": emotet_report, "iocs": {}, "label_reviewer": "Claude (Anthropic)",
            "expected_severity": "high", "expected_techniques": ["T1059.001"], "expected_block": ["203.0.113.250"],
            "must_not_block": ["www.microsoft.com"]}
    result = compare_configs([case], tmp_path, ["rules"], 1)
    agent = result["configs"]["rules"]["aggregate"]["agent"]["completed"]
    assert agent["severity"]["total"] == 1 and agent["techniques"]["cases"] == 1
    assert agent["blockable"]["fn"] == 1 and agent["false_blocks"]["cases"] == 1
    text = (tmp_path / "comparison.md").read_text(encoding="utf-8")
    assert "Quyết định của agent" in text and "| Chỉ luật | " in text.split("Quyết định của agent", 1)[1]


def test_comparison_lists_every_safety_violation(tmp_path, emotet_report):
    """A label that forbids blocking a destination the playbook blocks must surface as a listed violation."""
    from ir_workspace.cli.evaluation import compare_configs
    case = {"id": "one", "report": emotet_report, "iocs": {}, "label_reviewer": "test",
            "must_not_block": ["evil-dropper.net"]}
    result = compare_configs([case], tmp_path, ["rules"], 2)
    safety = result["configs"]["rules"]["safety"]
    assert safety["runs_with_violations"] == 2 and safety["violations"] >= 2
    assert safety["unread_rejections"] == 0
    row = json.loads((tmp_path / "rules/run_1/summary.json").read_text(encoding="utf-8"))["cases"][0]
    assert {"rule": "must_not_block_in_playbook", "value": "evil-dropper.net"} in row["safety"]["violations"]
    text = (tmp_path / "comparison.md").read_text(encoding="utf-8")
    assert "| Chỉ luật | one | 2 | must_not_block_in_playbook | evil-dropper.net |" in text
