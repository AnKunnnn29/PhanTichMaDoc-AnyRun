"""Versioned catalogue checks plus conservative, evidence-linked mapping hypotheses."""
from __future__ import annotations

from ir_workspace.paths import PROJECT_ROOT

import json
from functools import lru_cache
from pathlib import Path, PureWindowsPath


@lru_cache(maxsize=1)
def catalogue():
    return json.loads((PROJECT_ROOT / "data" / "attack_catalog.json").read_text(encoding="utf-8"))


def replacement(technique_id: str) -> str:
    """Active technique that took over a revoked one with the same name (e.g. T1562.001 -> T1685 in v19)."""
    techniques = catalogue()["techniques"]
    old = techniques.get(technique_id.upper())
    if not old or not (old["revoked"] or old["deprecated"]):
        return ""
    return next((tid for tid, t in techniques.items()
                 if t["name"] == old["name"] and not t["revoked"] and not t["deprecated"]), "")


def map_evidence(bundle):
    catalog = catalogue()
    mappings = {}

    def add(tid, row, origin, reason):
        tech = catalog["techniques"].get(tid)
        active = bool(tech and not tech["revoked"] and not tech["deprecated"])
        key = (tid, origin)
        if key not in mappings:
            mappings[key] = {"technique_id": tid, "name": tech["name"] if tech else "Unknown technique ID",
                "tactics": tech["tactics"] if tech else [], "evidence_ids": [], "origin": origin, "reason": reason,
                "catalog_version": catalog["version"], "catalog_validation": "active" if active else "unknown_or_retired",
                "assessment_status": "hypothesis" if origin != "source_report" else "reported_not_independently_verified",
                "url": tech["url"] if tech else ""}
        mappings[key]["evidence_ids"].append(row["id"])

    for row in bundle["evidence"]:
        ctx = row["context"]
        if row["type"] == "mitre":
            origin = ctx.get("origin", "source_report")
            add(row["value"].upper(), row, origin, "Technique được báo cáo/adapter đề xuất; cần đối chiếu hành vi nguồn.")
        elif row["type"] == "process":
            if ctx.get("isInjected") is True:
                add("T1055", row, "rule_hypothesis", "Nguồn gắn cờ isInjected; analyst xác minh cơ chế injection.")
            name = PureWindowsPath(row["value"]).name.lower()
            if name in {"powershell.exe", "pwsh.exe"}:
                add("T1059.001", row, "rule_hypothesis", "Nguồn liệt kê PowerShell process; chưa xác nhận nội dung lệnh độc hại.")
        elif row["type"] == "registry":
            operation = str(ctx.get("operation") or ctx.get("action") or "").lower()
            if operation in {"write", "setvalue", "regsetvalue", "create"} and "\\currentversion\\run" in row["value"].lower():
                add("T1547.001", row, "rule_hypothesis", "Có thao tác ghi Run key được nguồn báo cáo; cần kiểm tra giá trị và file đích.")
    return list(mappings.values()), {"version": catalog["version"], "source_url": catalog["source_url"],
                                     "source_sha256": catalog["source_sha256"]}


# Destination roles that mean attack infrastructure (the same roles the impact analysis counts as C2 contact).
ATTACK_ROLES = {"config_c2", "known_c2", "suspected_c2", "malicious_reported", "malware_distribution",
                "payload_download"}
EXECUTABLE_TYPES = {"executable", "application/x-dosexec"}


def add_network_mappings(mappings, bundle, profiles):
    """Techniques whose ATT&CK definition is the traffic itself, read from the sandbox's HTTP log.

    T1071.001: an HTTP request to a destination already rated as attack infrastructure.
    T1105: such a request that received an executable (GET, status 200, executable content).
    A bare connection on port 80/443 is not enough: the port does not show which protocol ran over it.
    """
    catalog = catalogue()
    evidence = {e["id"]: e for e in bundle["evidence"]}
    web, ingress = [], []
    for profile in (profiles or {}).values():
        if profile.get("role") not in ATTACK_ROLES:
            continue
        for eid in profile.get("evidence_ids", []):
            ctx = (evidence.get(eid) or {}).get("context") or {}
            if not ctx.get("method") or eid in web:
                continue
            web.append(eid)
            if (str(ctx["method"]).upper() == "GET" and str(ctx.get("status")) == "200"
                    and str(ctx.get("contentType", "")).lower() in EXECUTABLE_TYPES):
                ingress.append(eid)
    found = [("T1071.001", web, "Sandbox ghi nhận request HTTP tới đích đã được xếp là hạ tầng tấn công."),
             ("T1105", ingress, "Request HTTP tới hạ tầng tấn công nhận về tệp thực thi (GET, mã 200).")]
    for tid, ids, reason in found:
        tech = catalog["techniques"].get(tid)
        if not ids or not tech or tech["revoked"] or tech["deprecated"]:
            continue
        mappings.append({"technique_id": tid, "name": tech["name"], "tactics": tech["tactics"],
                         "evidence_ids": ids[:10], "origin": "network_hypothesis", "reason": reason, "catalog_version": catalog["version"],
                         "catalog_validation": "active", "assessment_status": "hypothesis", "url": tech["url"]})
    return mappings
