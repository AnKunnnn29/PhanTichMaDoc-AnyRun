import pytest

from ir_workspace.analysis import sandbox_compare
from ir_workspace.integrations import vt_client
from ir_workspace.integrations.vt_report import VirusTotalReportError, behaviour_to_report, behaviours_to_reports

SHA = "28c6a16b95f2ac819fcafd58f2d9cc4462450b4e4a8be2dd028fffc3422acd3c"
FILE = {"data": {"attributes": {
    "sha256": SHA, "md5": "ef6701ae3422f881eb14ade7b2d15f32", "sha1": "604ef9bc6268bd7b319c779926588692362d186e",
    "meaningful_name": "sample.exe", "size": 2010432, "type_description": "Win32 EXE",
    "sandbox_verdicts": {"C2AE": {"category": "malicious", "malware_names": ["RedlineStealer"]},
                         "SecondWrite": {"category": "harmless"}}}}}
# Shapes copied from a real /files/{sha256}/behaviours response, trimmed.
BEHAVIOURS = {"data": [
    {"attributes": {"sandbox_name": "C2AE", "verdicts": ["STEALER"], "verdict_labels": ["RedlineStealer"],
                    "ip_traffic": [{"transport_layer_protocol": "TCP", "destination_ip": "185.173.38.57",
                                    "destination_port": 80},
                                   {"transport_layer_protocol": "UDP", "destination_ip": "8.8.8.8",
                                    "destination_port": 53}],
                    "http_conversations": [{"url": "https://api.ip.sb:443/ip", "request_method": "GET",
                                            "response_status_code": 200}],
                    "processes_tree": [{"process_id": "2224", "name": '"C:\\Users\\a\\s.exe" -x',
                                        "children": [{"process_id": "2300", "name": "C:\\Windows\\cmd.exe"}]}],
                    "command_executions": ["cmd /c whoami"],
                    "registry_keys_set": [{"key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x",
                                           "value": "s.exe"}]}},
    {"attributes": {"sandbox_name": "CAPA", "mitre_attack_techniques": [{"id": "T1027.002"}]}},
    {"attributes": {"sandbox_name": "VMRay", "mitre_attack_techniques": [
        {"id": "T1082", "signature_description": "Reads system info"}, {"id": "not-a-ttp"}],
        "signature_matches": [{"name": "Enables process privilege", "severity": "IMPACT_SEVERITY_HIGH"}],
        "files_dropped": [{"sha256": "03aa093b0f8b2fd7a918e5ba6ffeae6206783d63f6f90529be626f48d9429c85",
                           "type": "TEXT"}, {"sha256": "short"}],
        "dns_lookups": [{"hostname": "api.ip.sb", "resolved_ips": ["104.26.13.31"]}],
        "mutexes_created": ["Global\\m1"]}},
    {"attributes": {"sandbox_name": "CAPE Sandbox", "ip_traffic": []}},
]}


def test_each_dynamic_sandbox_becomes_its_own_report_and_static_engines_are_skipped():
    reports = behaviours_to_reports(FILE, BEHAVIOURS)
    names = [r["data"]["analysis"]["sandbox"]["sandbox"] for r in reports]
    assert names == ["C2AE", "VMRay", "CAPE Sandbox"]  # CAPA never ran the sample

    c2ae = reports[0]["data"]["content"]
    assert c2ae["mainObject"]["hashes"]["sha256"] == SHA
    assert c2ae["scores"]["verdict"] == {"threatLevel": 2, "threat": "Malicious activity"}
    assert c2ae["scores"]["specs"]["knownThreat"] == "RedlineStealer"
    assert [(c["ip"], c["port"]) for c in c2ae["network"]["connections"]] == [("185.173.38.57", 80)]
    assert c2ae["network"]["httpRequests"][0]["domain"] == "api.ip.sb"
    procs = c2ae["processes"]
    assert [(p["pid"], p["ppid"], p["name"]) for p in procs[:2]] == [(2224, None, "s.exe"), (2300, 2224, "cmd.exe")]
    assert procs[2]["cmd"] == "cmd /c whoami"
    assert c2ae["registry"][0]["key"].endswith("\\Run\\x")

    vmray = reports[1]["data"]["content"]
    assert [m["id"] for m in vmray["mitre"]] == ["T1082"]
    assert vmray["behaviors"][0]["severity"] == "malicious"
    assert [d["hashes"]["sha256"] for d in vmray["dropped"]] == [
        "03aa093b0f8b2fd7a918e5ba6ffeae6206783d63f6f90529be626f48d9429c85"]
    assert vmray["synchronization"] == [{"name": "Global\\m1", "type": "mutex"}]
    # No verdict from the sandbox is "Unknown", not a clean result.
    assert vmray["scores"]["verdict"]["threat"] == "Unknown"


def test_converter_rejects_missing_hash_and_static_engines():
    with pytest.raises(VirusTotalReportError):
        behaviour_to_report({}, {"sandbox_name": "VMRay"})
    with pytest.raises(VirusTotalReportError):
        behaviour_to_report(FILE["data"]["attributes"], {"sandbox_name": "CAPA"})


class _Response:
    def __init__(self, status, body=None):
        self.status_code, self._body = status, body or {}
        self.content = b"{}"

    def json(self):
        return self._body


def test_client_needs_a_key_sends_only_the_hash_and_maps_errors(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    with pytest.raises(vt_client.VirusTotalError) as missing:
        vt_client.fetch_raw(SHA)
    assert missing.value.code == "virustotal_not_configured"

    monkeypatch.setenv("VT_API_KEY", "test-key")
    with pytest.raises(vt_client.VirusTotalError) as bad:
        vt_client.fetch_raw("not-a-hash")
    assert bad.value.code == "invalid_hash"

    calls = []

    def fake_get(url, params=None, headers=None, timeout=None):
        calls.append((url, params, headers))
        return _Response(200, FILE if url.endswith(SHA) else BEHAVIOURS)

    monkeypatch.setattr(vt_client.requests, "get", fake_get)
    reports = vt_client.fetch_reports(SHA.upper())
    assert len(reports) == 3
    assert [c[0] for c in calls] == [vt_client.API + "/files/" + SHA, vt_client.API + f"/files/{SHA}/behaviours"]
    assert calls[0][2] == {"x-apikey": "test-key"}

    monkeypatch.setattr(vt_client.requests, "get", lambda *a, **k: _Response(429))
    with pytest.raises(vt_client.VirusTotalError) as limited:
        vt_client.fetch_raw(SHA)
    assert (limited.value.status, limited.value.code) == (429, "virustotal_rate_limited")

    monkeypatch.setattr(vt_client.requests, "get",
                        lambda url, **k: _Response(200, FILE if url.endswith(SHA) else {"data": []}))
    with pytest.raises(vt_client.VirusTotalError) as empty:
        vt_client.fetch_reports(SHA)
    assert empty.value.code == "virustotal_no_behaviour"


def _payload(source, family="", destinations=(), techniques=()):
    return {"source": source, "file": {"sha256": SHA}, "threat": {"threat_name": family},
            "network_profiles": {d: {"value": d, "role": "unknown"} for d in destinations},
            "mitre_mappings": [{"technique_id": t} for t in techniques], "evidence_bundle": {"evidence": []}}


def test_multi_source_counts_confirmation_and_recall_against_sandbox_consensus():
    case = _payload("evaluation", "RedLine Stealer", ["185.173.38.57", "10.9.9.9"], ["T1082", "T1027.002"])
    others = [
        _payload("virustotal:C2AE", "RedlineStealer", ["185.173.38.57", "104.26.13.31"]),
        _payload("virustotal:VMRay", "", ["185.173.38.57", "104.26.13.31"], ["T1082", "T1027", "T1057"]),
        _payload("virustotal:CAPE Sandbox", "", [], ["T1057"]),
        {**_payload("virustotal:Other", "", ["1.1.1.1"]), "file": {"sha256": "f" * 64}},  # another file: ignored
    ]
    summary = sandbox_compare.multi_source_summary(case, others, min_agree=2)
    assert summary["sources"] == ["VT · C2AE", "VT · VMRay", "VT · CAPE Sandbox"]
    dims = {d["id"]: d for d in summary["dimensions"]}

    # Spelling differs, family is the same.
    assert dims["family"]["confirmed"]["rate"] == 1.0
    # 1 of the case's 2 destinations is seen elsewhere; 1 of the 2 destinations both others agree on was found.
    destinations = dims["suspicious_destinations"]
    assert (destinations["confirmed"]["hits"], destinations["confirmed"]["total"]) == (1, 2)
    assert (destinations["recall"]["hits"], destinations["recall"]["total"]) == (1, 2)
    # T1027.002 counts as T1027; T1057 is the consensus item the case missed.
    assert dims["attack_techniques"]["confirmed"]["rate"] == 1.0
    assert (dims["attack_techniques"]["recall"]["hits"], dims["attack_techniques"]["recall"]["total"]) == (0, 1)
    # Nobody else observed C2 or dropped files: those dimensions are not scored rather than scored zero.
    assert dims["c2"]["confirmed"] is None and dims["dropped_files"]["recall"] is None
    assert summary["overall"]["confirmed"]["total"] == 5 and summary["overall"]["confirmed"]["hits"] == 4
    assert summary["overall"]["confirmed"]["ci95"][0] < 0.8 < summary["overall"]["confirmed"]["ci95"][1]
    assert summary["jaccard"]["VT · VMRay"]["suspicious_destinations"] == round(1 / 3, 3)

    lines = sandbox_compare.multi_source_lines({"multi_source": summary})
    assert lines[0].startswith("Đối chiếu nhiều sandbox: Any.Run so với 3 sandbox")
    assert "80.0% (4/5" in lines[2]

    with pytest.raises(ValueError):
        sandbox_compare.multi_source_summary(case, [others[3]])
