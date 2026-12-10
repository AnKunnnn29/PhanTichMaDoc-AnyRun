"""Token accounting: every model reply's reported usage reaches the saved result and the comparison."""
import copy
import json

import pytest
import responses

from ir_workspace.ai.analysis_agent import TokenUsage, _call_model, agent_settings

pytestmark = pytest.mark.unit

DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"


def _reply(content, usage=None, finish="stop"):
    body = {"choices": [{"message": {"content": content}, "finish_reason": finish}]}
    if usage is not None:
        body["usage"] = usage
    return body


@responses.activate
def test_deepseek_usage_and_cache_hits_are_recorded(monkeypatch):
    monkeypatch.setenv("AGENT_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-placeholder")
    responses.post(DEEPSEEK_URL, json=_reply('{"tool": "list_actions"}', {
        "prompt_tokens": 1200, "completion_tokens": 80, "total_tokens": 1280,
        "prompt_cache_hit_tokens": 1000, "prompt_cache_miss_tokens": 200}))
    responses.post(DEEPSEEK_URL, json=_reply('{"tool": "list_actions"}', {
        "prompt_tokens": 300, "completion_tokens": 20, "total_tokens": 320}))
    usage = TokenUsage()
    for _ in range(2):
        _call_model([{"role": "user", "content": "x"}], {**agent_settings(), "usage": usage})
    assert usage.as_dict() == {"calls": 2, "calls_without_usage": 0, "prompt_tokens": 1500,
                               "completion_tokens": 100, "cached_prompt_tokens": 1000, "total_tokens": 1600}


@responses.activate
def test_openai_cached_tokens_and_missing_usage(monkeypatch):
    monkeypatch.setenv("AGENT_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "test-placeholder")
    url = agent_settings()["endpoint"] + "/chat/completions"
    responses.post(url, json=_reply('{"tool": "x"}', {"prompt_tokens": 50, "completion_tokens": 5,
                                                      "prompt_tokens_details": {"cached_tokens": 32}}))
    responses.post(url, json=_reply('{"tool": "x"}'))
    usage = TokenUsage()
    for _ in range(2):
        _call_model([{"role": "user", "content": "x"}], {**agent_settings(), "usage": usage})
    result = usage.as_dict()
    assert result["calls"] == 2 and result["calls_without_usage"] == 1
    assert (result["prompt_tokens"], result["completion_tokens"], result["cached_prompt_tokens"]) == (50, 5, 32)


@responses.activate
def test_ollama_counts_are_recorded(monkeypatch):
    monkeypatch.setenv("AGENT_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434")  # a loaded .env may point elsewhere
    responses.post("http://localhost:11434/api/chat", json={"message": {"content": '{"tool": "x"}'},
                                                            "done_reason": "stop", "prompt_eval_count": 70, "eval_count": 9})
    usage = TokenUsage()
    _call_model([{"role": "user", "content": "x"}], {**agent_settings(), "usage": usage})
    assert usage.as_dict()["prompt_tokens"] == 70 and usage.as_dict()["completion_tokens"] == 9


@responses.activate
def test_a_reply_cut_at_the_token_limit_still_costs_tokens(monkeypatch):
    monkeypatch.setenv("AGENT_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-placeholder")
    responses.post(DEEPSEEK_URL, json=_reply('{"tool": "sub', {"prompt_tokens": 900, "completion_tokens": 4096},
                                             finish="length"))
    usage = TokenUsage()
    with pytest.raises(json.JSONDecodeError):
        _call_model([{"role": "user", "content": "x"}], {**agent_settings(), "usage": usage})
    assert usage.as_dict()["completion_tokens"] == 4096 and usage.as_dict()["calls"] == 1


@responses.activate
def test_rate_limited_attempts_are_not_counted(monkeypatch):
    monkeypatch.setenv("AGENT_PROVIDER", "deepseek")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-placeholder")
    monkeypatch.setattr("ir_workspace.ai.analysis_agent.time.sleep", lambda seconds: None)
    responses.post(DEEPSEEK_URL, status=429)
    responses.post(DEEPSEEK_URL, json=_reply('{"tool": "x"}', {"prompt_tokens": 10, "completion_tokens": 1}))
    usage = TokenUsage()
    _call_model([{"role": "user", "content": "x"}], {**agent_settings(), "usage": usage})
    assert usage.as_dict()["calls"] == 1


def test_usage_is_optional_for_callers():
    usage = TokenUsage()
    assert usage.as_dict() == {"calls": 0, "calls_without_usage": 0, "prompt_tokens": 0,
                               "completion_tokens": 0, "cached_prompt_tokens": 0, "total_tokens": 0}


def _counting_model(answers):
    """Fake model that reports 100 prompt / 10 completion tokens per reply, as a provider would."""
    script = iter(answers)

    def fake(messages, settings):
        settings["usage"].add({"prompt_tokens": 100, "completion_tokens": 10, "cached_prompt_tokens": 40})
        answer = next(script)
        return answer(messages) if callable(answer) else copy.deepcopy(answer)
    return fake


def test_ioc_agent_result_carries_usage_of_every_batch(monkeypatch):
    from ir_workspace.ai import analysis_agent
    bundle = {"observables": [{"id": f"ioc-{n}", "type": "ip", "value": f"203.0.113.{n}", "evidence_ids": ["ev-1"],
                               "valid": True} for n in range(10)],
              "evidence": [{"id": "ev-1", "type": "connection", "source_path": "/x", "context": {}}]}
    monkeypatch.setenv("AGENT_PROVIDER", "ollama")
    monkeypatch.setenv("AGENT_PARALLEL", "1")
    monkeypatch.setattr(analysis_agent, "validate_findings", lambda *a: None)

    def submit(messages):
        ids = [o["id"] for o in json.loads(messages[1]["content"])["observables"]]
        if not any("get_evidence" in m["content"] for m in messages[2:]):
            return {"tool": "get_evidence", "evidence_ids": ["ev-1"]}
        return {"tool": "submit_findings", "findings": [
            {"ioc_id": i, "role": "network_destination", "explanation": "x", "purpose": "x", "severity": "low",
             "potential_impact": "x", "verification_needed": "x", "evidence_ids": ["ev-1"],
             "assessment_status": "hypothesis"} for i in ids]}
    monkeypatch.setattr(analysis_agent, "_call_model", _counting_model([submit] * 4))
    result = analysis_agent.investigate(bundle)
    assert result["mode"] == "llm"
    # 10 IOCs make two batches of at most 8; each reads evidence once, then submits.
    assert result["usage"]["calls"] == 4
    assert result["usage"]["prompt_tokens"] == 400 and result["usage"]["cached_prompt_tokens"] == 160
    json.dumps(result)


def test_rules_mode_reports_zero_usage(monkeypatch):
    from ir_workspace.ai import analysis_agent
    monkeypatch.setenv("AGENT_PROVIDER", "rules")
    result = analysis_agent.investigate({"observables": [], "evidence": []})
    assert result["usage"]["calls"] == 0


def test_case_agent_result_carries_usage(monkeypatch):
    from dataclasses import asdict
    from ir_workspace.ai import case_agent
    from ir_workspace.analysis.analysis_pipeline import run_pipeline
    from ir_workspace.demo.demo_data_wannacry import DEMO_WANNACRY_IOC, DEMO_WANNACRY_REPORT
    result, playbook = run_pipeline(copy.deepcopy(DEMO_WANNACRY_REPORT), copy.deepcopy(DEMO_WANNACRY_IOC))
    research = result.research
    bundle, behavior, mappings = research["evidence_bundle"], research["behavior_chain"], research["mitre_mappings"]
    keep = {"id", "title", "phase", "category", "priority", "response_profile", "objective", "evidence_ids"}
    actions = [{k: v for k, v in asdict(a).items() if k in keep} for a in playbook.actions]
    threat = {"verdict": result.threat_info.verdict, "threat_name": result.threat_info.threat_name,
              "threat_level": result.threat_info.threat_level, "tags": result.threat_info.tags}
    ids = [e["id"] for e in bundle["evidence"] if e["type"] == "process"][:1]
    # The demo case has threat level 4, so the rules put its impact at critical.
    assessment = {"summary": "Mẫu thực thi qua cmd.", "open_questions": ["Có trên endpoint nào?"],
                  "impact": {"severity": "critical", "summary": "Có dấu hiệu mã hóa.", "evidence_ids": ids},
                  "behavior_chain": [{"stage": "execution", "summary": "Process được ghi nhận.", "evidence_ids": ids,
                                      "mitre": [], "assessment_status": "reported"}],
                  "action_plan": [{"action_id": actions[0]["id"], "decision": "recommend", "priority": 1,
                                   "rationale": "Có evidence process.", "evidence_ids": ids}]}
    monkeypatch.setenv("AGENT_PROVIDER", "ollama")
    monkeypatch.setattr(case_agent, "_call_model", _counting_model([
        {"tool": "get_evidence", "args": {"evidence_ids": ids}},
        {"tool": "submit_assessment", "assessment": assessment}]))
    case = case_agent.investigate_case(bundle, behavior, mappings, actions, threat)
    assert case["mode"] == "llm"
    assert case["usage"]["calls"] == 2 and case["usage"]["total_tokens"] == 220
    json.dumps(case)


def _usage(calls, prompt, completion, cached=0):
    return {"calls": calls, "calls_without_usage": 0, "prompt_tokens": prompt, "completion_tokens": completion,
            "cached_prompt_tokens": cached, "total_tokens": prompt + completion}


def test_run_details_adds_both_parts_and_old_runs_have_none():
    from ir_workspace.cli.evaluation import run_details
    payload = {"agent_analysis": {"usage": _usage(3, 1000, 100, 600)}, "case_agent": {"usage": _usage(2, 500, 50)}}
    tokens = run_details(payload)["tokens"]
    assert tokens["total"] == _usage(5, 1500, 150, 600)
    assert tokens["ioc"]["calls"] == 3 and tokens["case"]["calls"] == 2
    assert run_details({"agent_analysis": {}, "case_agent": {}})["tokens"] is None


def test_comparison_reports_tokens_per_case_and_in_total(monkeypatch, tmp_path):
    from ir_workspace.cli import evaluation as module
    monkeypatch.setenv("AGENT_PROVIDER", "ollama")
    sizes = iter([(10, 4000), (12, 5000), (4, 1000), (6, 1200)] * 2)

    def fake(cases, output):
        output.mkdir(parents=True, exist_ok=True)
        rows = []
        for case in cases:
            calls, prompt = next(sizes)
            payload = {"agent_analysis": {"usage": _usage(calls, prompt, 100, prompt // 2)},
                       "case_agent": {"usage": _usage(1, 500, 50)}}
            rows.append({"id": case["id"], "pipeline_ms": 1, "llm_completed": True, "agent_mode": "llm",
                         "case_agent_mode": "llm", "decision_fingerprint": "x", "labels": {}, **module.run_details(payload)})
        return {"settings": {}, "cases": rows, "aggregate": {}}
    monkeypatch.setattr(module, "evaluate", fake)
    result = module.compare_configs([{"id": "big"}, {"id": "small"}], tmp_path, ["agent"], 2)
    tokens = result["configs"]["agent"]["tokens"]
    # Runs: big 10+1 / 4000+500, small 12+1 / 5000+500, then big 4+1 / 1000+500, small 6+1 / 1200+500.
    assert tokens["total"]["calls"] == 36 and tokens["total"]["prompt_tokens"] == 13200
    assert tokens["by_case"]["big"]["runs"] == 2
    assert tokens["by_case"]["big"]["median"]["calls"] == 8 and tokens["by_case"]["big"]["median"]["prompt_tokens"] == 3000
    assert tokens["per_run_median"]["total_tokens"] > 0
    text = (tmp_path / "comparison.md").read_text(encoding="utf-8")
    assert "## Token" in text and "| big |" in text


def test_rules_and_old_runs_have_no_token_table(tmp_path, emotet_report):
    from ir_workspace.cli.evaluation import compare_configs
    result = compare_configs([{"id": "one", "report": emotet_report, "iocs": {}}], tmp_path, ["rules"], 1)
    assert result["configs"]["rules"]["tokens"] is None
    assert "## Token" not in (tmp_path / "comparison.md").read_text(encoding="utf-8")
