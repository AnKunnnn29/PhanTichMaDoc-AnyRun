"""Convert VirusTotal sandbox behaviour reports to the report shape the analysis pipeline reads.

VirusTotal runs one file through several third-party and in-house sandboxes (CAPE,
VMRay, Dr.Web vxCube, C2AE, Jujubox, ...). `/files/{sha256}/behaviours` returns one
report per sandbox; each is converted on its own, so every sandbox stays a separate,
independent source. Static engines listed among them (CAPA) did not run the sample and
are skipped. Field names follow https://docs.virustotal.com/reference/file-behaviour-summary.
Everything is read defensively: the JSON may also be uploaded by hand.
"""
from __future__ import annotations

import re

from ir_workspace.integrations.triage_report import TTP_RE, _basename, _dict, _strings, _text

MAX_ROWS = 5000
# Listed under /behaviours but they analyse code statically: they never executed the sample.
STATIC_ENGINES = {"capa"}
SEVERITY = {"IMPACT_SEVERITY_HIGH": "malicious", "IMPACT_SEVERITY_MEDIUM": "suspicious"}
LEVEL = {"malicious": 2, "suspicious": 1, "harmless": 0, "undetected": 0}


class VirusTotalReportError(ValueError):
    pass


def _list(value) -> list:
    return value[:MAX_ROWS] if isinstance(value, list) else []


def _dicts(value) -> list[dict]:
    return [row for row in _list(value) if isinstance(row, dict)]


def _pid(value):
    text = _text(value, 20)
    return int(text) if text.isdigit() else None


def is_dynamic(behaviour: dict) -> bool:
    name = _text(_dict(behaviour).get("sandbox_name"), 80).strip().lower()
    return bool(name) and name not in STATIC_ENGINES


def _host(url: str) -> str:
    return re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/", 1)[0].rsplit("@", 1)[-1].split(":", 1)[0]


def _processes(behaviour: dict) -> list[dict]:
    rows, seen = [], set()

    def walk(nodes, parent):
        for node in _dicts(nodes):
            pid, image = _pid(node.get("process_id")), _text(node.get("name"), 4000)
            if image and (pid, image) not in seen:
                seen.add((pid, image))
                rows.append({"uuid": "", "pid": pid or 0, "ppid": parent, "parentName": "",
                             "name": _basename(image.split('"')[1] if image.startswith('"') else image.split(" ")[0]),
                             "path": image, "cmd": image, "indicators": [], "modules": [], "moduleCount": 0,
                             "isInjected": None, "scores": {"verdict": {"threatLevel": 0}}})
            walk(node.get("children"), pid)

    walk(behaviour.get("processes_tree") or behaviour.get("processes_list"), None)
    # Command lines the sandbox saw but could not tie to a process node.
    known = {row["cmd"] for row in rows}
    for cmd in _strings(behaviour.get("command_executions"), MAX_ROWS):
        if cmd not in known:
            rows.append({"uuid": "", "pid": 0, "ppid": None, "parentName": "", "name": "", "path": "", "cmd": cmd,
                         "indicators": [], "modules": [], "moduleCount": 0, "isInjected": None,
                         "scores": {"verdict": {"threatLevel": 0}}})
    return rows[:2000]


def _network(behaviour: dict) -> dict:
    connections = []
    for flow in _dicts(behaviour.get("ip_traffic")):
        port = flow.get("destination_port") if isinstance(flow.get("destination_port"), int) else None
        if port == 53:
            continue  # the sandbox resolver is transport, not a destination the sample chose
        connections.append({"ip": _text(flow.get("destination_ip"), 64), "port": port, "pid": None, "process": "",
                            "domain": "", "asn": "", "country": "", "reputation": ""})
    http = []
    for conv in _dicts(behaviour.get("http_conversations")):
        url = _text(conv.get("url"))
        if url:
            status = conv.get("response_status_code")
            http.append({"pid": None, "process": "", "method": _text(conv.get("request_method"), 16),
                         "status": str(status) if isinstance(status, int) else "", "ip": "", "port": None,
                         "url": url, "domain": _host(url), "country": "", "contentType": "", "size": "",
                         "reputation": "", "userAgent": ""})
    dns = [{"domain": _text(row.get("hostname"), 253), "ips": _strings(row.get("resolved_ips")), "reputation": ""}
           for row in _dicts(behaviour.get("dns_lookups")) if _text(row.get("hostname"))]
    return {"connections": connections, "httpRequests": http, "dnsRequests": dns, "alerts": []}


def _signatures(behaviour: dict) -> list[dict]:
    rows = []
    for sig in _dicts(behaviour.get("signature_matches")):
        name = _text(sig.get("name") or sig.get("description"), 300)
        if name:
            rows.append({"severity": SEVERITY.get(_text(sig.get("severity"), 40), "info"), "name": name,
                         "description": _text(sig.get("description"), 500), "processes": []})
    for alert in _dicts(behaviour.get("ids_alerts")):
        name = _text(alert.get("rule_msg"), 300)
        if name:
            severity = {"high": "malicious", "medium": "suspicious"}.get(_text(alert.get("alert_severity"), 10), "info")
            rows.append({"severity": severity, "name": "IDS: " + name, "description": "", "processes": []})
    return rows[:500]


def _family(file_attrs: dict, behaviour: dict, sandbox: str) -> str:
    verdict = _dict(_dict(file_attrs.get("sandbox_verdicts")).get(sandbox))
    names = _strings(behaviour.get("verdict_labels")) + _strings(verdict.get("malware_names"))
    return next((n for n in names if n and "generic" not in n.lower()), "")


def _level(file_attrs: dict, behaviour: dict, sandbox: str) -> int | None:
    """0-2 like Any.Run's threatLevel; None when the sandbox gave no verdict at all (not the same as clean)."""
    category = _text(_dict(_dict(file_attrs.get("sandbox_verdicts")).get(sandbox)).get("category"), 20).lower()
    if category in LEVEL:
        return LEVEL[category]
    labels = [v.upper() for v in _strings(behaviour.get("verdicts"))]
    if not labels:
        return None
    return 0 if all(v in {"CLEAN", "UNKNOWN"} for v in labels) else 2


def behaviour_to_report(file_attrs: dict, behaviour: dict) -> dict:
    """One sandbox's behaviour report, with the file object's hashes and that sandbox's verdict."""
    file_attrs, behaviour = _dict(file_attrs), _dict(behaviour)
    sha256 = _text(file_attrs.get("sha256"), 64).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise VirusTotalReportError("Thiếu SHA256 của tệp trong dữ liệu VirusTotal")
    if not is_dynamic(behaviour):
        raise VirusTotalReportError("Báo cáo này không phải của sandbox chạy mẫu")
    sandbox = _text(behaviour.get("sandbox_name"), 80)
    level = _level(file_attrs, behaviour, sandbox)
    family = _family(file_attrs, behaviour, sandbox)
    mitre, seen = [], set()
    for row in _dicts(behaviour.get("mitre_attack_techniques")):
        technique = _text(row.get("id"), 20).upper()
        if TTP_RE.fullmatch(technique) and technique not in seen:
            seen.add(technique)
            mitre.append({"id": technique, "name": "", "tactic": "", "origin": "source_report",
                          "evidence_text": _text(row.get("signature_description"), 500)})
    dropped = [{"filename": _text(row.get("path"), 500) or _text(row.get("sha256"), 64), "pid": None, "process": "",
                "hashes": {"md5": "", "sha256": _text(row.get("sha256"), 64).lower()},
                "type": _text(row.get("type"), 40), "timestamp": None}
               for row in _dicts(behaviour.get("files_dropped"))
               if re.fullmatch(r"[0-9a-fA-F]{64}", _text(row.get("sha256")))]
    registry = [{"key": _text(row.get("key"), 1000), "value": _text(row.get("value"), 1000), "operation": "write"}
                for row in _dicts(behaviour.get("registry_keys_set")) if _text(row.get("key"))]
    content = {
        "mainObject": {"filename": _text(file_attrs.get("meaningful_name"), 300) or sha256,
                       "size": file_attrs.get("size") if isinstance(file_attrs.get("size"), int) else 0,
                       "hashes": {k: _text(file_attrs.get(k), 64).lower() for k in ("md5", "sha1", "sha256")},
                       "type": _text(file_attrs.get("type_description"), 200), "mime": ""},
        "scores": {"verdict": {"threatLevel": level or 0,
                               "threat": "Unknown" if level is None else
                               ["No threats detected", "Suspicious activity", "Malicious activity"][level]},
                   "specs": {"knownThreat": family}},
        "mitre": mitre,
        "network": _network(behaviour),
        "processes": _processes(behaviour),
        "dropped": dropped[:MAX_ROWS],
        "registry": registry[:MAX_ROWS],
        "synchronization": [{"name": m, "type": "mutex"} for m in _strings(behaviour.get("mutexes_created"), MAX_ROWS)],
        "behaviors": _signatures(behaviour),
        "threatClasses": [], "indicators": [], "malwareConfig": [],
    }
    tags = [t.lower()[:80] for t in _strings(behaviour.get("tags"), 60)]
    return {"data": {"analysis": {
        "uuid": f"{sha256[:12]}-{re.sub(r'[^a-z0-9]+', '-', sandbox.lower()).strip('-')}", "status": "done",
        "duration": 0, "tags": tags, "options": {"os": {"version": "Unknown OS"}},
        "sandbox": {"name": "VirusTotal · " + sandbox, "sandbox": sandbox, "sample_id": sha256,
                    "url": f"https://www.virustotal.com/gui/file/{sha256}/behavior", "dynamic_reports": 1},
    }, "content": content}}


def behaviours_to_reports(file_object: dict, behaviours: dict) -> list[dict]:
    """Every dynamic sandbox report VirusTotal holds for the file, each converted on its own."""
    file_attrs = _dict(_dict(_dict(file_object).get("data")).get("attributes")) or _dict(file_object)
    reports = []
    for row in _dicts(_dict(behaviours).get("data")):
        attrs = _dict(row.get("attributes"))
        if is_dynamic(attrs):
            reports.append(behaviour_to_report(file_attrs, attrs))
    return reports
