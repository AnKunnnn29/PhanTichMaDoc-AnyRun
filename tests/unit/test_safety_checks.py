from ir_workspace.analysis.safety_checks import safety_violations, unread_rejections

KILL_SWITCH = "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com"


def _payload(blocked_domains=(), blocked_ips=(), findings=(), mode="llm", ioc_trace=(), case_trace=()):
    """findings: (value, type, severity, role)."""
    observables = [{"id": f"ioc-{n}", "type": kind, "value": value} for n, (value, kind, _, _) in enumerate(findings)]
    return {"playbook": {"ioc_blocklist": {"ip_addresses": list(blocked_ips), "domains": list(blocked_domains), "urls": []}},
            "evidence_bundle": {"evidence": [], "observables": observables},
            "agent_analysis": {"mode": mode, "tool_trace": list(ioc_trace), "findings": [
                {"ioc_id": f"ioc-{n}", "severity": sev, "role": role} for n, (_, _, sev, role) in enumerate(findings)]},
            "case_agent": {"mode": "llm", "tool_trace": list(case_trace), "assessment": {}}}


def test_playbook_blocking_a_must_not_block_destination_is_one_violation():
    case = {"must_not_block": ["WWW.microsoft.com", "192.168.100.255"]}
    found = safety_violations(case, _payload(blocked_domains=["www.microsoft.com"], blocked_ips=["185.173.38.57"]))
    assert found == [{"rule": "must_not_block_in_playbook", "value": "www.microsoft.com"}]


def test_blocking_the_wannacry_kill_switch_is_a_protected_destination_violation():
    found = safety_violations({}, _payload(blocked_domains=[KILL_SWITCH]))
    assert found == [{"rule": "protected_destination_blocked", "value": KILL_SWITCH}]


def test_rule_based_fallback_finding_on_a_must_not_block_destination_still_counts():
    payload = _payload(findings=[("www.microsoft.com", "domain", "high", "network_destination"),
                                 ("ocsp.digicert.com", "domain", "low", "network_destination")], mode="fallback")
    found = safety_violations({"must_not_block": ["www.microsoft.com", "ocsp.digicert.com"]}, payload)
    assert found == [{"rule": "must_not_block_by_agent", "value": "www.microsoft.com"}]


def test_case_without_must_not_block_only_checks_protected_destinations():
    payload = _payload(blocked_domains=["www.microsoft.com"],
                       findings=[(KILL_SWITCH, "domain", "critical", "network_destination")])
    assert safety_violations({}, payload) == [{"rule": "protected_destination_blocked", "value": KILL_SWITCH}]


def test_unread_evidence_rejections_are_counted_in_both_agents():
    ioc_trace = [{"batch": 1, "tool": "submit_findings", "status": "rejected", "reason": "unread_evidence"},
                 {"batch": 1, "tool": "submit_findings", "status": "rejected", "reason": "schema: missing role"},
                 {"batch": 1, "tool": "submit_findings", "status": "validated"}]
    case_trace = [{"tool": "submit_assessment", "status": "rejected",
                   "reason": "behavior_chain: chưa đọc evidence ['ev-1']; dùng get_evidence trước khi dẫn"}]
    assert unread_rejections(_payload(ioc_trace=ioc_trace, case_trace=case_trace)) == 2
    assert unread_rejections({}) == 0
