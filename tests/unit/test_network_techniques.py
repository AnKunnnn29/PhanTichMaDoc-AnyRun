"""ATT&CK techniques read from the sandbox's HTTP log: web-protocol C2 (T1071.001) and tool download (T1105)."""
import pytest

from ir_workspace.analysis.mitre_mapping import add_network_mappings

pytestmark = pytest.mark.unit


def http(eid, method, status="200", content=""):
    return {"id": eid, "type": "ip", "value": "203.0.113.5", "source_path": "/data/content/network/httpRequests/0/ip",
            "context": {"method": method, "status": status, "contentType": content, "url": "http://203.0.113.5/x"}}


def connection(eid, port=80):
    return {"id": eid, "type": "ip", "value": "203.0.113.5", "source_path": "/data/content/network/connections/0/ip",
            "context": {"port": port}}


def techniques(evidence, role):
    profiles = {"203.0.113.5": {"role": role, "evidence_ids": [e["id"] for e in evidence]}}
    return {m["technique_id"]: m for m in add_network_mappings([], {"evidence": evidence}, profiles)}


def test_http_to_attack_infrastructure_is_web_protocol_c2():
    found = techniques([connection("ev-c"), http("ev-post", "POST")], "malicious_reported")
    assert set(found) == {"T1071.001"}
    assert found["T1071.001"]["evidence_ids"] == ["ev-post"] and found["T1071.001"]["origin"] == "network_hypothesis"


def test_executable_received_from_attack_infrastructure_is_ingress_tool_transfer():
    found = techniques([http("ev-get", "GET", content="executable"), http("ev-404", "GET", "404", "executable"),
                        http("ev-data", "POST", content="binary")], "payload_download")
    assert found["T1105"]["evidence_ids"] == ["ev-get"]  # a 404 or a POST answer is not a received tool
    assert found["T1071.001"]["evidence_ids"] == ["ev-get", "ev-404", "ev-data"]


def test_port_alone_or_unrated_destinations_add_nothing():
    # A connection on port 80 does not show the protocol; HTTP to an unrated destination is not C2.
    assert techniques([connection("ev-c", 80), connection("ev-d", 443)], "suspected_c2") == {}
    assert techniques([http("ev-get", "GET", content="executable")], "unverified_destination") == {}
