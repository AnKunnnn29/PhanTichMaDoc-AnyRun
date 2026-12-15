"""Suspected C2 in sandbox reports that record no process per connection (the sandboxes VirusTotal shows)."""
import pytest

from ir_workspace.analysis.analysis_pipeline import run_pipeline
from ir_workspace.analysis.evidence import collect_evidence
from ir_workspace.integrations.network_intel import build_network_profiles
from ir_workspace.integrations.vt_report import behaviour_to_report

pytestmark = pytest.mark.unit


def vt_report(category, ip_traffic, dns=()):
    """One VirusTotal sandbox report in the shape /files/{sha256}/behaviours returns, converted."""
    attrs = {"sha256": "28c6a16b95f2ac819fcafd58f2d9cc4462450b4e4a8be2dd028fffc3422acd3c", "meaningful_name": "s.exe",
             "sandbox_verdicts": {"Zenbox": {"category": category}}}
    behaviour = {"sandbox_name": "Zenbox",
                 "ip_traffic": [{"destination_ip": ip, "destination_port": port} for ip, port in ip_traffic],
                 "dns_lookups": [{"hostname": host, "resolved_ips": ips} for host, ips in dns],
                 "processes_tree": [{"process_id": "2224", "name": "C:\\Users\\a\\s.exe"}]}
    return behaviour_to_report(attrs, behaviour)


def roles(report):
    return {p["value"]: p for p in build_network_profiles(collect_evidence(report, {})).values()}


def test_malicious_verdict_without_process_data_makes_a_bare_public_ip_suspected_c2():
    report = vt_report("malicious", [("162.241.208.52", 8080), ("74.208.17.10", 443), ("10.0.0.8", 445)],
                       dns=[("cdn.example.net", ["74.208.17.10"])])
    profiles = roles(report)
    c2 = profiles["162.241.208.52"]
    assert c2["role"] == "suspected_c2" and c2["c2_basis"] == "sandbox_verdict"
    assert c2["response"] == "block_after_verification"
    assert "không ghi tiến trình" in c2["summary"] and "knownThreat" not in c2["summary"]
    # Reached through a domain name, or a private address: not suspected.
    assert profiles["74.208.17.10"]["role"] == "unverified_destination"
    assert profiles["10.0.0.8"]["role"] == "local_network"
    _, playbook = run_pipeline(report, {}, source="virustotal")
    assert playbook.ioc_blocklist["ip_addresses"] == ["162.241.208.52"]


@pytest.mark.parametrize("category", ["harmless", "suspicious", "undetected"])
def test_without_a_malicious_verdict_a_bare_ip_stays_unverified(category):
    report = vt_report(category, [("162.241.208.52", 8080)])
    assert roles(report)["162.241.208.52"]["role"] == "unverified_destination"
    _, playbook = run_pipeline(report, {}, source="virustotal")
    assert playbook.ioc_blocklist["ip_addresses"] == []


def test_a_report_that_names_processes_still_needs_a_known_threat_process():
    report = vt_report("malicious", [("162.241.208.52", 8080)])
    report["data"]["content"]["network"]["connections"][0].update(pid=2224, process="s.exe")
    profiles = roles(report)
    assert profiles["162.241.208.52"]["role"] == "unverified_destination"
    assert profiles["162.241.208.52"]["c2_basis"] == ""


def test_a_bare_ip_on_the_port_of_an_unresolved_named_host_is_not_suspected():
    # The demo WannaCry report: the kill-switch domain was fetched over HTTP, its DNS answer is not in the report,
    # and 104.17.220.11:80 is most likely that host. Blocking it would let the ransomware run.
    report = vt_report("malicious", [("104.17.220.11", 80), ("162.241.208.52", 8080)])
    report["data"]["content"]["network"]["httpRequests"] = [
        {"pid": None, "process": "", "method": "GET", "status": "200", "ip": "", "port": None,
         "url": "http://www.iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com/", "domain": "", "contentType": ""}]
    profiles = roles(report)
    assert profiles["104.17.220.11"]["role"] == "unverified_destination"
    assert profiles["162.241.208.52"]["role"] == "suspected_c2"
    _, playbook = run_pipeline(report, {}, source="virustotal")
    commands = " ".join(c for a in playbook.actions for c in a.commands)
    assert "104.17.220.11" not in playbook.ioc_blocklist["ip_addresses"] and "remoteip=104.17.220.11" not in commands


def test_a_named_host_with_a_dns_answer_does_not_shield_other_ips():
    report = vt_report("malicious", [("162.241.208.52", 443)], dns=[("api.ip.sb", ["104.26.13.31"])])
    report["data"]["content"]["network"]["httpRequests"] = [
        {"pid": None, "process": "", "method": "GET", "status": "200", "ip": "", "port": None,
         "url": "https://api.ip.sb/ip", "domain": "api.ip.sb", "contentType": ""}]
    assert roles(report)["162.241.208.52"]["role"] == "suspected_c2"
