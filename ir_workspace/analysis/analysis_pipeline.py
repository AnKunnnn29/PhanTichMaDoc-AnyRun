# [ĐỌC CODE] Xương sống của hệ thống. Bắt đầu đọc từ hàm run_pipeline() ở dưới.
"""Shared evidence -> bounded Agent -> reviewed playbook pipeline for CLI and web."""
from __future__ import annotations

import copy
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from ir_workspace.analysis.analyzer import MalwareAnalyzer
from ir_workspace.ai.analysis_agent import agent_settings, investigate, pipeline_deadline
from ir_workspace.ai.case_agent import CASE_PROMPT_VERSION, SINGLE_SHOT_CASE_PROMPT_VERSION, apply_case_plan, investigate_case
from ir_workspace.analysis.evidence import PIPELINE_VERSION, collect_evidence, digest, validate_bundle
from ir_workspace.analysis.incident_response import IncidentResponseGenerator
from ir_workspace.core.validation import validate_report
from ir_workspace.analysis.mitre_mapping import add_network_mappings, map_evidence, catalogue
from ir_workspace.ai.response_policy import exclusions
from ir_workspace.analysis.operational_guidance import apply_guidance
from ir_workspace.integrations.network_intel import build_network_profiles, enrich_network_profiles
from ir_workspace.analysis.impact_analysis import analyze_impact
from ir_workspace.analysis.completeness import data_completeness
from ir_workspace.analysis.sandbox_compare import comparison_lines, multi_source_lines
from ir_workspace.analysis.remediation import build_case_actions, merge_actions
from ir_workspace.analysis.deep_analysis import build_deep_analysis, family_catalog


def analysis_key(report, iocs) -> str:
    # Entire inputs AND analysis settings: never family names or shared dropped-file hashes.
    settings = agent_settings()
    case_prompt = SINGLE_SHOT_CASE_PROMPT_VERSION if settings["strategy"] == "single_shot" else CASE_PROMPT_VERSION
    return "case-" + digest([PIPELINE_VERSION, case_prompt, settings, catalogue()["source_sha256"],
                             family_catalog()["source_sha256"], report, iocs])


def build_behavior(bundle):
    evidence = bundle["evidence"]
    events, edges = [], []
    processes, uuids = {}, {}
    pid_counts = Counter(str(e["context"].get("pid")) for e in evidence if e["type"] == "process")
    uuid_counts = Counter(e["context"].get("uuid") for e in evidence if e["type"] == "process")
    graph_edges = {e["context"].get("childUuid"): e["id"] for e in evidence if e["type"] == "process_relation"}
    for row in evidence:
        if row["type"] == "process":
            pid = row["context"].get("pid")
            if pid and pid_counts[str(pid)] == 1:
                processes[str(pid)] = row["id"]
            uid = row["context"].get("uuid")
            if uid and uuid_counts[uid] == 1:
                uuids[uid] = row["id"]
    for row in evidence:
        if row["type"] in {"mitre", "module", "pe_metadata", "file_type", "process_relation"}:
            continue
        context = row["context"]
        timestamp = context.get("timestamp") or context.get("time")
        events.append({"step": len(events) + 1, "stage": row["type"], "event": row["value"],
                       "timestamp": timestamp, "order_basis": "source_timestamp" if timestamp else "source_order_not_chronology",
                       "evidence": row["id"], "evidence_ids": [row["id"]], "mitre": "",
                       "ir_action": "Xác minh artifact trên endpoint/log; chưa suy ra quan hệ nhân quả."})
        pid, ppid = context.get("pid"), context.get("ppid")
        graph_parent = uuids.get(context.get("parentUuid")) if context.get("ppidBasis") == "graph_uuid" else None
        parent = graph_parent or processes.get(str(ppid))
        if row["type"] == "process" and parent:
            # Public reports name the parent without its PID; a unique-name match is an inference.
            inferred = context.get("ppidBasis") == "unique_parent_name"
            refs = [parent, row["id"]] + ([graph_edges[context["uuid"]]] if graph_parent and context.get("uuid") in graph_edges else [])
            edges.append({"source": parent, "target": row["id"],
                          "relation": "parent_by_unique_name" if inferred else "reported_parent_process",
                          "parent_basis": context.get("ppidBasis", "source_ppid"), "evidence_ids": refs,
                          "assessment_status": "inferred" if inferred else "reported"})
        elif row["type"] != "process" and pid and str(pid) in processes:
            edges.append({"source": processes[str(pid)], "target": row["id"], "relation": "reported_process_artifact",
                          "evidence_ids": [processes[str(pid)], row["id"]], "assessment_status": "reported"})
    return {"events": events, "relations": edges,
            "limitations": ["Thứ tự nguồn không chứng minh trình tự thời gian hoặc quan hệ nhân quả.",
                            "Không dựng quan hệ process/artifact khi nguồn thiếu PID.",
                            "Quan hệ cha-con có nhãn inferred được suy ra từ tên tiến trình cha duy nhất, không phải PPID của nguồn."]}


def run_pipeline(report, iocs, source="manual"):
    # Đây là "xương sống" của cả hệ thống: nhận báo cáo Any.Run, trả về (kết quả phân tích, playbook).
    # Đọc theo thứ tự các bước dưới đây, mỗi bước ứng với một mục trong báo cáo Chương 3:
    #   1. Kiểm tra đầu vào + chuẩn hóa thành evidence/observable      (mục 3.3)
    #   2. Dựng hồ sơ mạng, tra cứu uy tín đích                         (mục 3.4)
    #   3. Phân tích bằng luật: tác động, chuỗi hành vi, ATT&CK         (mục 3.4)
    #   4. Sinh playbook từ mẫu + hành động riêng của ca này            (mục 3.6)
    #   5. Hai AI Agent diễn giải và bị kiểm chứng trích dẫn            (mục 3.5)
    #   6. Gói mọi thứ vào result.research để lưu và hiển thị
    # Agent IOC chạy song song với các bước 3-4 vì nó không ảnh hưởng playbook.
    started = time.perf_counter()
    deadline = pipeline_deadline()  # shared by both agents, counted from the start of the analysis
    # --- Bước 1: kiểm tra đầu vào, chuẩn hóa thành bằng chứng ---
    validate_report(report, iocs)
    report, iocs = copy.deepcopy(report), copy.deepcopy(iocs)
    result = MalwareAnalyzer().parse_report(report, iocs)
    bundle = collect_evidence(report, iocs)
    validate_bundle(bundle)
    # Keep malformed candidates in the evidence viewer, but exclude them from
    # operational blocklists and command/query templates.
    valid = [o for o in bundle["observables"] if o["valid"]]
    result.iocs.ips = [o["value"] for o in valid if o["type"] == "ip"]
    result.iocs.domains = [o["value"] for o in valid if o["type"] == "domain"]
    result.iocs.urls = [o["value"] for o in valid if o["type"] == "url"]
    result.iocs.file_hashes = [{o["type"]: o["value"]} for o in valid if o["type"] in {"md5", "sha1", "sha256"}]
    result.iocs.filenames = [o["value"] for o in valid if o["type"] == "file"]
    # --- Bước 2: hồ sơ mạng cho từng đích (C2, hạ tầng hợp lệ, nội bộ...) ---
    network_profiles = build_network_profiles(bundle)
    # Simulated demo indicators are not worth (or safe to imply as) real intel lookups.
    threat_intel = enrich_network_profiles(network_profiles, enabled=not str(source).startswith("demo"))
    # The per-IOC agent does not feed the playbook or the case agent, so it runs alongside them.
    ioc_pool = ThreadPoolExecutor(max_workers=1)
    ioc_future = ioc_pool.submit(investigate, bundle, network_profiles, deadline)
    # --- Bước 3: phân tích bằng luật, không dùng AI ---
    impact = analyze_impact(report, bundle, network_profiles)
    behavior = build_behavior(bundle)
    mappings, catalog_meta = map_evidence(bundle)
    add_network_mappings(mappings, bundle, network_profiles)
    deep = build_deep_analysis(report, bundle, mappings, {"threat_name": result.threat_info.threat_name})
    result.threat_info.mitre_techniques = [{"id": m["technique_id"], "name": m["name"],
        "tactic": ", ".join(t.replace("-", " ").title() for t in m["tactics"])}
        for m in {m["technique_id"]: m for m in mappings if m["catalog_validation"] == "active"}.values()]
    # --- Bước 4: playbook mẫu theo NIST, rồi lọc những đích không được chặn ---
    playbook = IncidentResponseGenerator().generate(result)
    excluded = exclusions(bundle)
    listed = {row["value"] for row in excluded}
    # Whitelisted OS/CDN traffic and sandbox-local addresses are context, not blocking targets.
    # Unrated destinations are watched in logs, not blocked, until there is evidence of their role.
    excluded += [{"type": p["type"], "value": p["value"],
                  "reason": p["meaning"] + (" Theo dõi trong log; chưa đủ bằng chứng để chặn." if p["response"] == "monitor"
                                            else " Không đưa vào danh sách chặn."),
                  "evidence_ids": p["evidence_ids"], "source_url": ""}
                 for p in network_profiles.values()
                 if p["response"] in {"do_not_block", "ignore", "monitor"} and p["value"] not in listed]
    for field, kind in (("ip_addresses", "ip"), ("domains", "domain"), ("urls", "url")):
        denied = {o["value"] for o in excluded if o["type"] == kind}
        playbook.ioc_blocklist[field] = [v for v in playbook.ioc_blocklist.get(field, []) if v not in denied]
    playbook.timeline = behavior["events"]
    # Do not imply independent ATT&CK validation or a timestamp that does not exist.
    by_type = {}
    for row in bundle["evidence"]:
        by_type.setdefault(row["type"], []).append(row["id"])
    for n, action in enumerate(playbook.actions):
        action.id = "action-" + digest([analysis_key(report, iocs), n, action.title])[:20]
        category = (action.category + " " + action.title).lower()
        kinds = {"file", "md5", "sha1", "sha256"}
        if any(term in category for term in ("mạng", "network", "c2", "scope")):
            kinds = {"ip", "domain", "url"}
        elif "process" in category or "tiến trình" in category or "bộ nhớ" in category:
            kinds = {"process", "mitre"}
        elif "persistence" in category or "registry" in category:
            kinds = {"registry", "mitre"}
        action.evidence_ids = [eid for kind in sorted(kinds) for eid in by_type.get(kind, [])]
        # These are candidate supporting references; reviewers must assess semantic relevance.
        action.preconditions = ["Xác minh evidence và mục tiêu trên hệ thống thực tế.",
                                "Bảo toàn bằng chứng; chuyên viên xem xét tác động trước khi áp dụng."]
        action.risks = ["Có thể gián đoạn dịch vụ hoặc làm mất bằng chứng nếu áp dụng sai mục tiêu."]
        action.blocked = not bool(action.evidence_ids)
        apply_guidance(action, result, bundle)
        action.description = "Khuyến nghị có điều kiện, cần analyst đối chiếu evidence trước khi áp dụng. " + action.description
        action.nist_function = "DE" if "identification" in action.phase.lower() else "RC" if "recovery" in action.phase.lower() else "ID.IM" if "lessons" in action.phase.lower() else "RS"
    threat = {"verdict": result.threat_info.verdict, "threat_name": result.threat_info.threat_name,
              "threat_level": result.threat_info.threat_level, "tags": result.threat_info.tags}
    # Actions built from this case's facts replace the generic template of the same kind.
    evidence_by_id = {e["id"]: e for e in bundle["evidence"]}
    case_actions = build_case_actions(report, impact, network_profiles, threat)
    for n, action in enumerate(case_actions):
        action.id = "action-" + digest([analysis_key(report, iocs), "case", n, action.title])[:20]
        action.blocked = not bool(action.evidence_ids)
        action.related_observations = [{"id": i, "type": evidence_by_id[i]["type"], "value": evidence_by_id[i]["value"]}
                                       for i in action.evidence_ids if i in evidence_by_id][:6]
        action.nist_function = "DE" if "identification" in action.phase.lower() else "RC" if "recovery" in action.phase.lower() else "ID.IM" if "lessons" in action.phase.lower() else "RS"
    playbook.actions = merge_actions(playbook.actions, case_actions)
    coverage = data_completeness(report)
    # --- Bước 5: agent điều tra hồ sơ (tối đa 10 bước, trích dẫn phải đã đọc) ---
    case_agent = investigate_case(bundle, behavior, mappings, [
        {"id": a.id, "title": a.title, "phase": a.phase, "category": a.category, "priority": a.priority,
         "response_profile": a.response_profile, "objective": a.objective, "evidence_ids": a.evidence_ids, "origin": a.origin}
        for a in playbook.actions], threat, network_profiles, impact, deep, deadline, coverage=coverage)
    apply_case_plan(playbook.actions, case_agent)
    try:
        agent = ioc_future.result()
    finally:
        ioc_pool.shutdown(wait=True)
    # --- Bước 6: gói toàn bộ kết quả; chuyên viên vẫn phải duyệt từng hành động ---
    result.research = {
        "case_id": "case-" + uuid.uuid4().hex, "analysis_fingerprint": analysis_key(report, iocs),
        "pipeline_version": PIPELINE_VERSION, "source": source,
        "evidence_bundle": bundle, "agent_analysis": agent, "case_agent": case_agent, "behavior_chain": behavior,
        "network_profiles": network_profiles, "threat_intel_status": threat_intel, "impact_analysis": impact, "mitre_mappings": mappings,
        **deep,
        "mitre_catalog": catalog_meta,
        "data_completeness": coverage,
        "response_exclusions": excluded,
        "analysis_status": "insufficient_data" if result.threat_info.verdict == "Unknown" else "completed_with_review_required",
        "nist": {"revision": "SP 800-61 Rev.3", "framework": "CSF 2.0", "mapping": "local operational mapping; not a compliance certification"},
        "review_revision": 0, "review_history": [],
        "metrics": {"pipeline_ms": round((time.perf_counter() - started) * 1000, 2),
                    "ioc_count": len(agent["findings"]), "evidence_count": len(bundle["evidence"]),
                    "source_reference_integrity": True, "semantic_accuracy": "not_measured"},
    }
    return result, playbook


def research_markdown(payload: dict) -> str:
    """One renderer shared by CLI/web Markdown exports; escape report-controlled markup."""
    import html
    def safe(value):
        return html.escape(str(value), quote=True).replace("|", "&#124;").replace("`", "&#96;").replace("\n", " ")
    agent = payload.get("agent_analysis")
    if not agent:
        return ""
    lines = ["", "## Phân tích IOC và bằng chứng", "",
             f"Case: {safe(payload.get('case_id'))}",
             f"Agent: {safe(agent['mode'])}; model: {safe(agent['model'])}; prompt: {safe(agent['prompt_version'])}",
             "Kiểm tra tham chiếu không thay thế đánh giá tính đúng đắn của nhận định bởi analyst.", "",
             *([safe((payload.get("data_completeness") or {}).get("note")), ""]
               if (payload.get("data_completeness") or {}).get("note") else []),
             "| IOC ID | Vai trò dự kiến | Mục đích | Nguy cơ giả định | Diễn giải | Ảnh hưởng | Cần xác minh | Evidence |",
             "|---|---|---|---|---|---|---|---|"]
    for row in agent["findings"]:
        cells = [row["ioc_id"], row["role"], row.get("purpose", ""), row["severity"], row["explanation"],
                 row["potential_impact"], row["verification_needed"], row["evidence_ids"]]
        lines.append("| " + " | ".join(safe(cell) for cell in cells) + " |")
    impact = payload.get("impact_analysis")
    if impact and impact["categories"]:
        lines += ["", "### Tác động và thiệt hại", "", safe(impact["summary"]), ""]
        for c in impact["categories"]:
            lines += [f"#### {safe(c['title'])} ({safe(c['severity'])})"] + ["- " + safe(f) for f in c["facts"]]
            lines += ["", "Ảnh hưởng: " + safe(c["impact"]), "Hướng xử lý: " + safe(c["response_hint"]),
                      "Evidence: " + safe(", ".join(c["evidence_ids"][:10])), ""]
        lines += ["- " + safe(x) for x in impact["limitations"]]
    for compared in (comparison_lines(payload), multi_source_lines(payload)):
        if compared:
            lines += ["", "### " + safe(compared[0]), ""] + ["- " + safe(x.strip()) for x in compared[1:]]
    profiles = [p for p in (payload.get("network_profiles") or {}).values()
                if p["role"] not in {"benign_infrastructure", "local_network"}]
    if payload.get("network_profiles"):
        lines += ["", "### Phân tích đích mạng", "",
                  f"{len(payload['network_profiles']) - len(profiles)} đích là hạ tầng hợp lệ/mạng nội bộ sandbox, không đưa vào danh sách chặn.",
                  "", "| Đích | Vai trò | Mức | Diễn giải | Ảnh hưởng | Cần xác minh |", "|---|---|---|---|---|---|"]
        for p in profiles:
            lines.append("| " + " | ".join(safe(p[k]) for k in ("value", "role", "severity", "summary", "impact", "verify")) + " |")
    case = payload.get("case_agent")
    if case:
        a = case["assessment"]
        lines += ["", "### Agent điều tra hồ sơ", "",
                  f"Chế độ: {safe(case['mode'])}; model: {safe(case['model'])}; prompt: {safe(case['prompt_version'])}; "
                  f"số bước: {case['steps_used']}/{case['max_steps']}; evidence đã đọc: {len(case['evidence_read'])}",
                  "", safe(a["summary"]), "", f"Ảnh hưởng: {safe(a['impact']['severity'])} — {safe(a['impact']['summary'])}"]
        if a.get("network_data_note"):
            lines += ["", safe(a["network_data_note"])]
        if a.get("network_alerts"):
            lines += ["", "#### Cảnh báo mạng theo nguồn", "",
                      "Đối chiếu cảnh báo với tiến trình và nhật ký trước khi xác định vai trò đích mạng.", "",
                      "| Cảnh báo | Phân loại nguồn | Tiến trình | PID | Evidence |", "|---|---|---|---|---|"]
            for row in a["network_alerts"]:
                lines.append("| " + " | ".join(safe(row[k]) for k in ("message", "class", "process", "pid", "evidence_id")) + " |")
        lines += ["", "| Giai đoạn | MITRE | Trạng thái | Nhận định | Evidence |", "|---|---|---|---|---|"]
        for s in a["behavior_chain"]:
            lines.append("| " + " | ".join(safe(v) for v in (s["stage"], ", ".join(s["mitre"]), s["assessment_status"], s["summary"], ", ".join(s["evidence_ids"]))) + " |")
        lines += ["", "| Action ID | Quyết định Agent | Ưu tiên | Lý do |", "|---|---|---|---|"]
        for row in a["action_plan"]:
            lines.append("| " + " | ".join(safe(v) for v in (row["action_id"], row["decision"], row["priority"], row["rationale"])) + " |")
        lines += [""] + ["- Cần xác minh: " + safe(q) for q in a["open_questions"]]
        lines += [""] + ["- Bước " + safe(t["step"]) + ": " + safe(t["tool"]) + " → " + safe(t["status"]) for t in case["tool_trace"]]
        lines += ["- Cảnh báo: " + safe(w) for w in case["warnings"]]
    lines += ["", "### Bằng chứng nguồn", "", "| ID | Loại | Giá trị | Nguồn và vị trí | SHA256 nguồn |", "|---|---|---|---|---|"]
    for row in payload["evidence_bundle"]["evidence"]:
        lines.append("| " + " | ".join(safe(v) for v in (row["id"], row["type"], row["value"], row["source_id"] + row["source_path"], row["source_sha256"])) + " |")
    if payload.get("response_exclusions"):
        lines += ["", "### Ngoại lệ ứng cứu", "", "| Đích | Lý do | Nguồn |", "|---|---|---|"]
        for row in payload["response_exclusions"]:
            lines.append("| " + " | ".join(safe(row[k]) for k in ("value", "reason", "source_url")) + " |")
    lines += ["", "### Xem xét khuyến nghị", "", "| Action ID | Trạng thái | Người xem xét | Lý do |", "|---|---|---|---|"]
    for row in payload["playbook"]["actions"]:
        review = row.get("review", {})
        lines.append("| " + " | ".join(safe(v) for v in (row.get("id"), row.get("status"), review.get("reviewer", ""), review.get("reason", ""))) + " |")
    lines += ["", "### Hướng dẫn khắc phục theo từng đề xuất", ""]
    from ir_workspace.analysis.deep_analysis import deep_report_lines
    lines += ["", "### Phân tích sâu", ""] + [safe(line) for line in deep_report_lines(payload)] + [""]
    for row in payload['playbook']['actions']:
        lines += ['#### ' + safe(row.get('title', '')), safe(row.get('objective', '')), safe(row.get('target_scope', ''))]
        lines += [f'{index}. {safe(step)}' for index, step in enumerate(row.get('steps', []), 1)]
        lines += ['Tiêu chí xác minh: ' + safe(' '.join(row.get('verification', []))), 'Nếu phát sinh ảnh hưởng: ' + safe(row.get('rollback', '')), '']
    return "\n".join(lines) + "\n"
