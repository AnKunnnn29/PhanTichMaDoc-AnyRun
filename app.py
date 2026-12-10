# -*- coding: utf-8 -*-
"""
app.py  –  Flask web server cho AnyRun IR Tool GUI
Chạy: python app.py  →  truy cập http://localhost:5000
Chạy model LLM: & "$env:LOCALAPPDATA\\Programs\\Ollama\\ollama.exe" pull llama3.1:8b
"""

import gzip, io, sys, os, json, threading, time, tempfile, re
from collections import defaultdict, deque
from functools import wraps
from pathlib import Path
from dataclasses import asdict
from ir_workspace.analysis.analysis_pipeline import run_pipeline, analysis_key, research_markdown
from ir_workspace.storage.case_store import find_case, save_case, load_case, review_action, attach_static_analysis, attach_comparison
from ir_workspace.analysis.code_evidence import static_record, import_vm_analysis
from ir_workspace.analysis.sandbox_compare import compare_payloads
from ir_workspace.integrations.triage_report import TriageReportError, is_triage_report, triage_to_report
from ir_workspace.integrations.triage_client import TriageError, fetch_report as fetch_triage_report, find_sample as find_triage_sample
from ir_workspace.storage.runtime_storage import cloud_mode, reports_dir as runtime_reports_dir

if sys.platform == "win32" and __name__ == "__main__":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from flask import Flask, Response, request, jsonify, send_from_directory, stream_with_context
from werkzeug.exceptions import RequestEntityTooLarge
from ir_workspace.analysis.analyzer import MalwareAnalyzer
from ir_workspace.analysis.incident_response import IncidentResponseGenerator
from ir_workspace.demo.demo_data import DEMO_REPORT, DEMO_IOC
from ir_workspace.demo.demo_data_wannacry import DEMO_WANNACRY_REPORT, DEMO_WANNACRY_IOC
from ir_workspace.demo.demo_data_redline import DEMO_REDLINE_REPORT, DEMO_REDLINE_IOC
from ir_workspace.ai.ml_engine import MLThreatPredictor
from ir_workspace.integrations.markdown_importer import markdown_to_anyrun_report
from ir_workspace.ai.ai_assistant import answer_remediation, answer_remediation_stream, get_ai_status
from ir_workspace.reporting.reporter import build_html_report, build_ir_evaluation, build_malware_analysis, export_payload_pdf
from ir_workspace.reporting.siem_exporter import SIEM_EXTENSIONS, SIEM_FORMATS, build_siem_export
from ir_workspace.storage.history_store import (
    extract_hashes_from_report,
    load_history as load_local_history,
    record_analysis,
    task_uuid_from_report,
)
from ir_workspace.core.validation import (
    MAX_REPORT_UPLOAD_BYTES,
    MAX_SANDBOX_UPLOAD_BYTES,
    REPORT_EXTENSIONS,
    SANDBOX_SAMPLE_EXTENSIONS,
    ValidationError,
    validate_api_key,
    validate_task_uuid,
    validate_upload_size,
    validate_uploaded_filename,
    validate_url,
)
from ir_workspace.integrations.ghidra_analyzer import analyze_sample as analyze_sample_with_ghidra
from ir_workspace.integrations.ghidra_analyzer import ghidra_status
from ir_workspace.integrations.anyrun_client import AnyRunAuthError, AnyRunNotFoundError
from ir_workspace.integrations.anyrun_public_report import AnyRunPublicReportError, load_public_report, load_saved_report_html

app = Flask(__name__, static_folder="static", template_folder="templates")
app.config["MAX_CONTENT_LENGTH"] = MAX_SANDBOX_UPLOAD_BYTES
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

analyzer = MalwareAnalyzer()
ir_gen = IncidentResponseGenerator()
ml_predictor = MLThreatPredictor()
_rate_buckets = defaultdict(deque)


@app.before_request
def cloud_capability_guard():
    if cloud_mode() and request.path in ('/api/submit_analyze/url', '/api/submit_analyze/file', '/api/open_reports'):
        return _error_response('Bản web hỗ trợ gửi mẫu lấy Task ID. Khi sandbox hoàn tất, dán Task ID vào mục Liên kết / Task ID để lấy kết quả. Chức năng chờ tự động và mở thư mục dùng trên máy tính.', 400, 'local_only')


@app.after_request
def keep_workspace_cookie(response):
    if cloud_mode():
        from flask import g
        if hasattr(g, 'workspace_id'):
            response.set_cookie('ir_workspace', g.workspace_id, secure=True, httponly=True, samesite='Lax')
        if request.path.startswith('/api/'):
            response.headers['Cache-Control'] = 'private, no-store'
    return response


def _server_api_key():
    """API key trong .env, chỉ dùng cho bản chạy trên máy."""
    if cloud_mode():
        return ""
    key = os.getenv("ANYRUN_API_KEY", "").strip()
    return "" if key in ("", "your_api_key_here", "your_anyrun_api_key_here") else key


def _resolve_api_key(value):
    """Ưu tiên key người dùng nhập; nếu trống thì dùng key trong .env của máy chủ."""
    if isinstance(value, str) and value.strip():
        return validate_api_key(value)
    return validate_api_key(_server_api_key())


def _error_response(message, status=400, code="bad_request"):
    return jsonify({"ok": False, "error": message, "code": code}), status


@app.errorhandler(RequestEntityTooLarge)
def _handle_request_too_large(_exc):
    return _error_response("Payload vượt quá giới hạn kích thước cho phép", 413, "payload_too_large")


@app.errorhandler(ValidationError)
def _handle_validation_error(exc):
    return _error_response(str(exc))


def _json_body():
    body = request.get_json(silent=True)
    if body is None:
        return {}
    if not isinstance(body, dict):
        raise ValidationError("JSON body phải là object")
    return body


def _client_ip():
    return request.remote_addr or "local"


def rate_limit(max_requests=60, window_seconds=60):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            now = time.time()
            key = (_client_ip(), request.endpoint or request.path)
            bucket = _rate_buckets[key]
            while bucket and now - bucket[0] >= window_seconds:
                bucket.popleft()
            if len(bucket) >= max_requests:
                return _error_response(
                    "Quá nhiều request. Vui lòng chờ và thử lại.",
                    429,
                    "rate_limited",
                )
            bucket.append(now)
            return func(*args, **kwargs)

        return wrapper

    return decorator


# ── helpers ────────────────────────────────────────────────────────────────


def _client_payload(payload):
    """The browser reads evidence rows, never the raw report copy kept for verification. Sending it
    only made responses heavier (close to Vercel's 4.5 MB limit), so it stays on the server."""
    bundle = payload.get("evidence_bundle") if isinstance(payload, dict) else None
    if not isinstance(bundle, dict) or not bundle.get("sources"):
        return payload
    sources = [{"id": src.get("id"), "sha256": src.get("sha256"), "content_omitted": True}
               for src in bundle["sources"] if isinstance(src, dict)]
    return {**payload, "evidence_bundle": {**bundle, "sources": sources}}


def _build_payload(report_json, ioc_json, use_cache=True, source="manual"):
    if use_cache:
        cached = find_case(analysis_key(report_json, ioc_json))
        if cached and "fallback" not in (cached.get("agent_analysis", {}).get("mode"), cached.get("case_agent", {}).get("mode")):
            cached["cache"] = {"hit": True, "reason": "Trùng toàn bộ nội dung và phiên bản/cấu hình phân tích"}
            return _client_payload(cached)

    result, playbook = run_pipeline(report_json, ioc_json, source=source)
    f = result.file_info

    actions_list = [asdict(a) for a in playbook.actions]

    ml_result = ml_predictor.predict(result)

    payload = {
        **result.research,
        "task_uuid": result.task_uuid,
        "analysis_url": result.analysis_url,
        "os_env": result.os_env,
        "duration": result.duration_seconds,
        "file": (
            {
                "name": f.name if f else "",
                "size": f.size if f else 0,
                "type": f.file_type if f else "",
                "md5": f.md5 if f else "",
                "sha1": f.sha1 if f else "",
                "sha256": f.sha256 if f else "",
            }
            if f
            else None
        ),
        "threat": {
            "verdict": result.threat_info.verdict,
            "threat_level": result.threat_info.threat_level,
            "threat_name": result.threat_info.threat_name,
            "tags": result.threat_info.tags,
            "mitre": result.threat_info.mitre_techniques,
            "ml": ml_result,
        },
        "network": {
            "ips": result.network.ip_addresses,
            "domains": result.network.domains,
            "urls": result.network.urls,
            "http": result.network.http_requests[:20],
            "dns": result.network.dns_queries,
        },
        "processes": {
            "list": result.processes.processes[:30],
            "injected": result.processes.injected_processes,
            "dropped": result.processes.dropped_files,
            "registry": result.processes.registry_keys[:20],
            "mutexes": result.processes.mutexes,
        },
        "malware_analysis": build_malware_analysis(result),
        "ir_evaluation": build_ir_evaluation(result, playbook),
        "playbook": {
            "malware_name": playbook.malware_name,
            "severity": playbook.severity,
            "threat_level": playbook.threat_level,
            "summary": playbook.summary,
            "mitigation": playbook.mitigation_summary,
            "actions": actions_list,
            "ioc_blocklist": playbook.ioc_blocklist,
            "severity_score": playbook.severity_score,
            "timeline": playbook.timeline,
            "scope_hunting": playbook.scope_hunting,
        },
    }
    save_case(payload)
    record_analysis(payload, source=source)
    return _client_payload(payload)


def _get_optional_anyrun_iocs(client, task_id):
    try:
        return client.get_task_iocs(task_id)
    except (AnyRunAuthError, AnyRunNotFoundError):
        return {}


def _build_public_report_payload(task_id, source_ref="", use_cache=True):
    report_json = load_public_report(task_id, source_ref=source_ref, reports_dir=runtime_reports_dir())
    return _build_payload(report_json, {}, use_cache=use_cache, source="anyrun:public-report")


def _load_json_upload(field_name, required=True):
    upload = request.files.get(field_name)
    if not upload:
        if required:
            raise ValueError(f"Thiếu file JSON: {field_name}")
        return {}
    filename = validate_uploaded_filename(upload.filename, {".json"}, field_name)
    raw = upload.read()
    validate_upload_size(len(raw), MAX_REPORT_UPLOAD_BYTES, filename)
    try:
        loaded = json.loads(raw.decode("utf-8-sig"))
        if not isinstance(loaded, (dict, list)):
            raise ValueError("top-level JSON phải là object hoặc array")
        return loaded
    except Exception as exc:
        raise ValueError(f"File {field_name} không phải JSON hợp lệ: {exc}") from exc


def _load_report_upload(field_name, supplemental_text=""):
    upload = request.files.get(field_name)
    if not upload:
        raise ValueError(f"Thiếu file report: {field_name}")
    filename = validate_uploaded_filename(upload.filename, REPORT_EXTENSIONS, field_name)
    raw = upload.read()
    validate_upload_size(len(raw), MAX_REPORT_UPLOAD_BYTES, filename)
    text = raw.decode("utf-8-sig", errors="replace")
    if supplemental_text:
        text = f"{text}\n\n## Manually copied ANY.RUN indicators\n{supplemental_text}"
    if not text.strip():
        raise ValueError(
            f"File report '{filename}' đang rỗng (0 byte). "
            "Hãy tải lại Results/Text Report từ Any.Run; không dùng file Get Sample .bin."
        )
    if filename.lower().endswith((".md", ".txt")):
        return markdown_to_anyrun_report(text, filename)
    if filename.lower().endswith((".html", ".htm")):
        return load_saved_report_html(text)
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError("File .json không chứa JSON hợp lệ; dùng .md/.txt cho báo cáo văn bản") from exc
    # A Triage overview report is converted to the shape the pipeline reads.
    return triage_to_report(loaded) if is_triage_report(loaded) else loaded


def _save_temp_upload(upload, max_bytes=MAX_SANDBOX_UPLOAD_BYTES):
    filename = validate_uploaded_filename(upload.filename, SANDBOX_SAMPLE_EXTENSIONS, "file")
    raw = upload.read()
    validate_upload_size(len(raw), max_bytes, filename)
    suffix = Path(filename).suffix.lower()
    with tempfile.NamedTemporaryFile(
        delete=False,
        dir=tempfile.gettempdir() if cloud_mode() else os.getcwd(),
        prefix="tmp_upload_",
        suffix=suffix,
    ) as tmp:
        tmp.write(raw)
        return tmp.name


# ── routes ─────────────────────────────────────────────────────────────────


from ir_workspace.web.pages import pages
from ir_workspace.storage.sample_cases import list_samples, load_sample

app.register_blueprint(pages)


@app.route("/api/config", methods=["GET"])
def get_config():
    """Trả về config public; API key chỉ ở máy chủ, không gửi xuống trình duyệt."""
    return jsonify({
        "ok": True,
        "data": {
            "cloud_mode": cloud_mode(),
            "ui_version": "response-v2",
            "has_api_key": bool(_server_api_key()),
        }
    })


EXPERIMENT_RESULTS = Path(__file__).resolve().parent / "data" / "experiment_2026-12.json"


@app.route("/api/experiment", methods=["GET"])
def experiment_results():
    """Committed results of the 12/2026 evaluation (built by scripts/build_experiment_data.py)."""
    try:
        data = json.loads(EXPERIMENT_RESULTS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _error_response("Chưa có dữ liệu kết quả thực nghiệm.", 404, "experiment_missing")
    return jsonify({"ok": True, "data": data})


@app.route("/api/demo/<string:malware>", methods=["GET"])
def demo(malware):
    try:
        if malware == "wannacry":
            return jsonify(
                {"ok": True, "data": _build_payload(DEMO_WANNACRY_REPORT, DEMO_WANNACRY_IOC, use_cache=False, source="demo:wannacry")}
            )
        elif malware == "redline":
            return jsonify(
                {"ok": True, "data": _build_payload(DEMO_REDLINE_REPORT, DEMO_REDLINE_IOC, use_cache=False, source="demo:redline")}
            )
        else:
            return jsonify({"ok": True, "data": _build_payload(DEMO_REPORT, DEMO_IOC, use_cache=False, source="demo:emotet")})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/analyze", methods=["POST"])
@rate_limit(max_requests=20)
def analyze():
    try:
        body = _json_body()
        api_key_raw = body.get("api_key", "") or _server_api_key()
        task_id = validate_task_uuid(body.get("task_id"))
        task_ref = body.get("task_ref") or task_id
        force_analyze = bool(body.get("force_analyze", False))
        from ir_workspace.integrations.anyrun_client import AnyRunClient

        # Nếu có API key → dùng authenticated API
        if api_key_raw and api_key_raw.strip():
            api_key = validate_api_key(api_key_raw)
            try:
                client = AnyRunClient(api_key)
                report_json = client.get_task_report(task_id)
                ioc_json = _get_optional_anyrun_iocs(client, task_id)
                payload = _build_payload(report_json, ioc_json, use_cache=not force_analyze, source="anyrun:task")
            except AnyRunAuthError:
                # Fallback về public report nếu API key invalid
                payload = _build_public_report_payload(task_id, source_ref=task_ref, use_cache=not force_analyze)
        else:
            # Không có API key → dùng public report
            payload = _build_public_report_payload(task_id, source_ref=task_ref, use_cache=not force_analyze)

        return jsonify(
            {
                "ok": True,
                "data": payload,
            }
        )
    except ValidationError as e:
        return _error_response(str(e))
    except AnyRunPublicReportError as e:
        return _error_response(str(e), e.status, e.code)
    except AnyRunAuthError as e:
        return _error_response(
            (
                f"{e} API key có thể hợp lệ, nhưng Any.Run đang từ chối report JSON cho task này. "
                "Nếu task xem được trên web, hãy thử tab Import Report hoặc dùng report export từ Any.Run."
            ),
            403,
            "anyrun_report_forbidden",
        )
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.route("/api/analyze/json", methods=["POST"])
@rate_limit(max_requests=30)
def analyze_json_upload():
    """Free-account workflow: import JSON/Markdown exported from Any.Run, or a report page saved from the browser."""
    try:
        supplemental_text = request.form.get("supplemental_text", "")
        force_analyze = request.form.get("force_analyze", "").lower() in ("1", "true", "yes")
        report_json = _load_report_upload("report_file", supplemental_text)
        ioc_json = _load_json_upload("ioc_file", required=False)
        return jsonify(
            {"ok": True, "data": _build_payload(report_json, ioc_json, use_cache=not force_analyze, source="import")}
        )
    except AnyRunPublicReportError as e:
        return _error_response(str(e), e.status, e.code)
    except (ValidationError, ValueError) as e:
        return _error_response(str(e))
    except Exception as e:
        return _error_response(str(e), 500, "internal_error")


@app.route("/api/ghidra/status", methods=["GET"])
def ghidra_status_route():
    if cloud_mode():
        return jsonify({"ok": True, "data": {"available": False, "status": "local_only", "setup_hint": "Ghidra cần chạy bản trên máy tính."}})
    return jsonify({"ok": True, "data": ghidra_status()})


@app.route("/api/ghidra/analyze", methods=["POST"])
@rate_limit(max_requests=8)
def ghidra_analyze_upload():
    """Local static malware analysis with optional Ghidra headless enrichment."""
    if cloud_mode():
        return _error_response("Ghidra cần chạy bản trên máy tính.", 400, "local_only")
    tmp_path = ""
    try:
        if "sample_file" not in request.files:
            raise ValidationError("Không có file mẫu để phân tích Ghidra")
        timeout_raw = request.form.get("timeout") or os.environ.get("GHIDRA_TIMEOUT", "180")
        try:
            timeout = max(30, min(600, int(timeout_raw)))
        except ValueError:
            timeout = 180
        case_id = (request.form.get("case_id") or "").strip()
        case = load_case(case_id) if case_id else None
        if case_id and not case:
            raise ValidationError("Không tìm thấy hồ sơ để gắn kết quả Ghidra")
        tmp_path = _save_temp_upload(request.files["sample_file"])
        result = analyze_sample_with_ghidra(tmp_path, timeout=timeout)
        result["triage"]["filename"] = request.files["sample_file"].filename or result["triage"]["filename"]
        if case and result["code_evidence"]["behaviors"]:
            # Stored with the case so every export shows the listing beside the sandbox findings.
            result["static_analysis"] = static_record(result, case)
            attach_static_analysis(case_id, result["static_analysis"])
        return jsonify({"ok": True, "data": result})
    except (ValidationError, ValueError) as e:
        return _error_response(str(e))
    except Exception as e:
        return _error_response(str(e), 500, "ghidra_error")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


@app.route("/api/ghidra/import", methods=["POST"])
@rate_limit(max_requests=8)
def ghidra_import_result():
    """Attach a Ghidra result analysed in an isolated VM. No sample ever touches this host."""
    try:
        case_id = (request.form.get("case_id") or "").strip()
        case = load_case(case_id) if case_id else None
        if not case:
            raise ValidationError("Cần mở một hồ sơ sandbox trước khi nhập kết quả Ghidra từ VM")
        analysis = _load_json_upload("result_file", required=True)
        record = import_vm_analysis(analysis, case)
        if not record["code_evidence"]["behaviors"]:
            raise ValidationError("Kết quả Ghidra không có lệnh gọi API theo dõi để gắn vào hồ sơ")
        attach_static_analysis(case_id, record)
        return jsonify({"ok": True, "data": {"static_analysis": record}})
    except (ValidationError, ValueError) as e:
        return _error_response(str(e))
    except Exception as e:
        return _error_response(str(e), 500, "ghidra_error")


def _triage_report_for_case(case):
    """The Triage analysis of the case's sample: an uploaded overview, or fetched by hash."""
    if request.files.get("report_file"):
        overview = _load_json_upload("report_file")
        dynamic = _load_json_upload("dynamic_file", required=False)
        return triage_to_report(overview, [dynamic] if dynamic else [])
    from ir_workspace.integrations.hash_lookup import case_hash_candidates
    missing = None
    for _label, value in case_hash_candidates(case)[:4]:
        try:
            return fetch_triage_report(find_triage_sample(value))
        except TriageError as exc:
            if exc.code != "triage_not_found":
                raise
            missing = exc
    raise missing or TriageError("Hồ sơ không có SHA256 để tìm trên Triage", 400, "invalid_hash")


@app.route("/api/cases/<case_id>/compare/triage", methods=["POST"])
@rate_limit(max_requests=6)
def compare_case_with_triage(case_id):
    """Analyse the same sample's Triage report and store the dimension-by-dimension comparison."""
    try:
        case = load_case(case_id)
        if not case:
            return _error_response("Không tìm thấy phân tích", 404)
        report = _triage_report_for_case(case)
        sample_id = report["data"]["analysis"]["sandbox"]["sample_id"]
        other = _build_payload(report, {}, source="triage:" + sample_id)
        comparison = compare_payloads(case, other)
        comparison["sandbox_url"] = report["data"]["analysis"]["sandbox"]["url"]
        attach_comparison(case_id, comparison)
        return jsonify({"ok": True, "data": {"sandbox_comparison": comparison}})
    except TriageError as e:
        return _error_response(str(e), e.status, e.code)
    except (TriageReportError, ValidationError, ValueError) as e:
        return _error_response(str(e))
    except Exception as e:
        return _error_response(str(e), 500, "internal_error")


@app.route("/api/cases/<case_id>/compare/virustotal", methods=["POST"])
@rate_limit(max_requests=4)
def compare_case_with_virustotal(case_id):
    """Score the case against every sandbox VirusTotal ran the same sample in."""
    from ir_workspace.analysis.multi_sandbox import virustotal_summary
    from ir_workspace.integrations.hash_lookup import case_hash_candidates
    from ir_workspace.integrations.vt_client import VirusTotalError
    from ir_workspace.storage.case_store import attach_multi_source
    try:
        case = load_case(case_id)
        if not case:
            return _error_response("Không tìm thấy phân tích", 404)
        hashes = [value for _label, value in case_hash_candidates(case) if len(value) == 64][:3]
        summary = virustotal_summary(case, hashes)
        attach_multi_source(case_id, summary)
        return jsonify({"ok": True, "data": {"multi_source": summary}})
    except VirusTotalError as e:
        return _error_response(str(e), e.status, e.code)
    except (ValidationError, ValueError) as e:
        return _error_response(str(e))
    except Exception as e:
        return _error_response(str(e), 500, "internal_error")


@app.route("/api/submit/url", methods=["POST"])
@rate_limit(max_requests=10)
def submit_url():
    try:
        body = _json_body()
        api_key = _resolve_api_key(body.get("api_key"))
        url = validate_url(body.get("url"))
        from ir_workspace.integrations.anyrun_client import AnyRunClient

        client = AnyRunClient(api_key)
        res = client.submit_url(url)
        task_id = res.get("data", {}).get("taskid", "")
        return jsonify({"ok": True, "task_id": task_id, "message": f"Đã submit! Task ID: {task_id}"})
    except (ValidationError, ValueError) as e:
        return _error_response(str(e))
    except Exception as e:
        return _error_response(str(e), 400)


@app.route("/api/submit/file", methods=["POST"])
@rate_limit(max_requests=10)
def submit_file():
    tmp_path = ""
    try:
        api_key = _resolve_api_key(request.form.get("api_key"))
        if "file" not in request.files:
            raise ValidationError("Không có file")
        tmp_path = _save_temp_upload(request.files["file"])
        from ir_workspace.integrations.anyrun_client import AnyRunClient

        client = AnyRunClient(api_key)
        res = client.submit_file(tmp_path)
        task_id = res.get("data", {}).get("taskid", "")
        return jsonify({"ok": True, "task_id": task_id, "message": f"Đã submit! Task ID: {task_id}"})
    except (ValidationError, ValueError) as e:
        return _error_response(str(e))
    except Exception as e:
        return _error_response(str(e), 400)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


# ── Submit + Wait + Analyze (như main.py) ─────────────────────────────────

# Lưu trạng thái task đang chờ: {task_id: {status, progress, message, data, _created_at}}
_task_jobs = {}
_task_lock = threading.Lock()
_JOB_TTL = 1800  # 30 phút – tự động xóa entry cũ


def _cleanup_old_jobs():
    """Background thread: xóa các job đã hoàn tất/lỗi và cũ hơn TTL."""
    while True:
        time.sleep(300)  # kiểm tra mỗi 5 phút
        cutoff = time.time() - _JOB_TTL
        with _task_lock:
            expired = [
                tid
                for tid, job in _task_jobs.items()
                if job.get("_created_at", 0) < cutoff and job.get("status") in ("done", "error")
            ]
            for tid in expired:
                del _task_jobs[tid]


_cleanup_thread = threading.Thread(target=_cleanup_old_jobs, daemon=True)
_cleanup_thread.start()


def _poll_and_analyze(api_key, task_id, max_wait=300):
    """Chạy trong thread riêng: polling → analyze → lưu kết quả."""
    from ir_workspace.integrations.anyrun_client import AnyRunClient, AnyRunNotFoundError

    client = AnyRunClient(api_key)
    elapsed = 0
    interval = 10
    steps = [
        "Đã submit lên Any.Run sandbox...",
        "Sandbox đang khởi động môi trường...",
        "Đang chạy mẫu trong sandbox...",
        "Đang thu thập kết quả phân tích...",
        "Đang trích xuất IOC...",
    ]
    step_idx = 0
    with _task_lock:
        _task_jobs[task_id] = {
            "status": "running",
            "progress": 5,
            "message": steps[0],
            "data": None,
            "error": None,
            "_created_at": time.time(),
        }
    while elapsed < max_wait:
        time.sleep(interval)
        elapsed += interval
        pct = min(85, int(elapsed / max_wait * 100))
        msg = steps[min(step_idx, len(steps) - 1)]
        step_idx += 1
        with _task_lock:
            _task_jobs[task_id]["progress"] = pct
            _task_jobs[task_id]["message"] = msg
        try:
            report = client.get_task_report(task_id)
            status = report.get("data", {}).get("analysis", {}).get("status", "")
            if status in ("done", "failed"):
                ioc_json = _get_optional_anyrun_iocs(client, task_id)
                payload = _build_payload(report, ioc_json, source="anyrun:submit")
                with _task_lock:
                    _task_jobs[task_id] = {
                        "status": "done",
                        "progress": 100,
                        "message": "Hoàn tất!",
                        "data": payload,
                        "error": None,
                    }
                return
        except AnyRunNotFoundError:
            pass
        except Exception as e:
            with _task_lock:
                _task_jobs[task_id] = {
                    "status": "error",
                    "progress": 0,
                    "message": str(e),
                    "data": None,
                    "error": str(e),
                }
            return
    with _task_lock:
        _task_jobs[task_id] = {
            "status": "error",
            "progress": 0,
            "message": f"Timeout sau {max_wait}s – sandbox chưa hoàn tất.",
            "data": None,
            "error": "timeout",
        }


@app.route("/api/submit_analyze/url", methods=["POST"])
@rate_limit(max_requests=10)
def submit_analyze_url():
    """Submit URL → polling → analyze (1 bước, như main.py --url)."""
    try:
        body = _json_body()
        api_key = _resolve_api_key(body.get("api_key"))
        url = validate_url(body.get("url"))
        from ir_workspace.integrations.anyrun_client import AnyRunClient

        client = AnyRunClient(api_key)
        res = client.submit_url(url)
        task_id = res.get("data", {}).get("taskid", "")
        if not task_id:
            return jsonify({"ok": False, "error": "Không nhận được task ID từ Any.Run"}), 400
        t = threading.Thread(target=_poll_and_analyze, args=(api_key, task_id), daemon=True)
        t.start()
        return jsonify({"ok": True, "task_id": task_id})
    except (ValidationError, ValueError) as e:
        return _error_response(str(e))
    except Exception as e:
        return _error_response(str(e), 400)


@app.route("/api/submit_analyze/file", methods=["POST"])
@rate_limit(max_requests=10)
def submit_analyze_file():
    """Submit file → polling → analyze (1 bước, như main.py --file)."""
    tmp_path = ""
    try:
        api_key = _resolve_api_key(request.form.get("api_key"))
        if "file" not in request.files:
            raise ValidationError("Không có file")
        tmp_path = _save_temp_upload(request.files["file"])
        from ir_workspace.integrations.anyrun_client import AnyRunClient

        client = AnyRunClient(api_key)
        res = client.submit_file(tmp_path)
        task_id = res.get("data", {}).get("taskid", "")
        if not task_id:
            return jsonify({"ok": False, "error": "Không nhận được task ID từ Any.Run"}), 400
        t = threading.Thread(target=_poll_and_analyze, args=(api_key, task_id), daemon=True)
        t.start()
        return jsonify({"ok": True, "task_id": task_id})
    except (ValidationError, ValueError) as e:
        return _error_response(str(e))
    except Exception as e:
        return _error_response(str(e), 400)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


@app.route("/api/task_status/<task_id>", methods=["GET"])
def task_status(task_id):
    """Polling endpoint: trả về trạng thái job đang chờ."""
    with _task_lock:
        job = _task_jobs.get(task_id)
    if not job:
        return jsonify({"ok": False, "error": "Không tìm thấy job"}), 404
    return jsonify({"ok": True, **job})


@app.route("/api/open_reports", methods=["GET"])
def open_reports():
    """Mở thư mục reports trong File Explorer."""
    reports_dir = os.path.join(os.getcwd(), "reports")
    os.makedirs(reports_dir, exist_ok=True)
    if sys.platform == "win32":
        os.startfile(reports_dir)
    return jsonify({"ok": True, "path": reports_dir})


@app.route("/api/history", methods=["POST"])
@rate_limit(max_requests=20)
def history():
    try:
        body = _json_body()
        api_key = _resolve_api_key(body.get("api_key"))
        from ir_workspace.integrations.anyrun_client import AnyRunClient

        client = AnyRunClient(api_key)
        res = client.get_history(limit=15)
        tasks = res.get("data", {}).get("tasks", []) or []
        return jsonify({"ok": True, "tasks": tasks})
    except (ValidationError, ValueError) as e:
        return _error_response(str(e))
    except AnyRunAuthError as e:
        return _error_response(str(e), 403, "anyrun_history_forbidden")
    except Exception as e:
        return _error_response(str(e), 400)


def _json_response(body: dict, status: int = 200):
    """JSON, gzipped when the browser accepts it: a large case stays under Vercel's 4.5 MB response limit."""
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    if len(raw) > 256_000 and "gzip" in request.headers.get("Accept-Encoding", ""):
        response = Response(gzip.compress(raw, 6), status=status, mimetype="application/json")
        response.headers["Content-Encoding"] = "gzip"
        response.headers["Vary"] = "Accept-Encoding"
        return response
    return Response(raw, status=status, mimetype="application/json")


@app.route("/api/history/local", methods=["GET"])
def local_history():
    """Local app history: analyses already parsed by this tool, then the shipped sample cases."""
    items = []
    for item in load_local_history():
        clean = {k: v for k, v in item.items() if k != "payload"}
        payload = item.get("payload") or {}
        clean["summary"] = {
            "observable_ids": [o["id"] for o in payload.get("evidence_bundle", {}).get("observables", []) if o.get("id")],
            "action_statuses": [a.get("status", "pending") for a in payload.get("playbook", {}).get("actions", [])],
            "source": payload.get("source", item.get("source", "")),
        }
        items.append(clean)
    own = {item.get("id") for item in items}
    items.extend(sample for sample in list_samples() if sample["id"] not in own)
    items.sort(key=lambda item: str(item.get("created_at", ""))[:19], reverse=True)  # newest first, any time zone suffix
    return _json_response({"ok": True, "items": items})


@app.route("/api/history/local/latest", methods=["GET"])
def local_history_latest():
    """Return the newest local analysis payload so the UI can survive reloads."""
    for item in load_local_history():
        payload = item.get("payload")
        if payload:
            return jsonify({"ok": True, "data": _client_payload(payload)})
    return jsonify({"ok": False, "error": "Chua co lich su phan tich"}), 404


@app.route("/api/history/local/save", methods=["POST"])
@rate_limit(max_requests=30)
def local_history_save():
    """Persist a browser-restored analysis payload into local backend history."""
    body = _json_body()
    data = body.get("data") or {}
    source = body.get("source") or "browser"
    if not data:
        return jsonify({"ok": False, "error": "Chua co du lieu phan tich"}), 400
    try:
        # The browser holds the slim copy; keep the full server snapshot in history when there is one.
        sources = (data.get("evidence_bundle") or {}).get("sources") or []
        if data.get("case_id") and any(isinstance(s, dict) and s.get("content_omitted") for s in sources):
            data = load_case(data["case_id"]) or data
        entry = record_analysis(data, source=source)
        clean = {k: v for k, v in entry.items() if k != "payload"}
        return jsonify({"ok": True, "item": clean})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/history/local/<path:item_id>", methods=["GET"])
def local_history_item(item_id):
    for item in load_local_history():
        if item.get("id") == item_id:
            payload = item.get("payload")
            if payload:
                return _json_response({"ok": True, "data": _client_payload(payload)})
    sample = load_sample(item_id)
    if sample:
        # Keep it in this browser's case store so reviews, comparisons and exports work as for an imported report.
        # Entries saved by older versions (actions without ids) can still be read, just not reviewed.
        if all(isinstance(a, dict) and a.get("id") for a in (sample.get("playbook") or {}).get("actions") or []):
            save_case(sample)
            sample = load_case(item_id) or sample
        return _json_response({"ok": True, "data": _client_payload(sample)})
    return jsonify({"ok": False, "error": "Khong tim thay muc lich su"}), 404


@app.route("/api/ai/remediation", methods=["POST"])
@rate_limit(max_requests=20)
def ai_remediation():
    body = _json_body()
    question = body.get("question", "")
    data = chat_payload(body)
    from ir_workspace.integrations.hash_lookup import lookup_requested
    if not data and not lookup_requested(question):
        return jsonify({"ok": False, "error": "Chua co du lieu phan tich"}), 400
    try:
        return jsonify({"ok": True, **answer_remediation(question, data)})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/ai/remediation/stream", methods=["POST"])
@rate_limit(max_requests=20)
def ai_remediation_stream():
    body = _json_body()
    question = body.get("question", "")
    data = chat_payload(body)
    from ir_workspace.integrations.hash_lookup import lookup_requested
    if not data and not lookup_requested(question):
        return jsonify({"ok": False, "error": "Chua co du lieu phan tich"}), 400

    def generate():
        try:
            for event in answer_remediation_stream(question, data):
                yield json.dumps({"ok": True, **event}, ensure_ascii=False) + "\n"
        except Exception as exc:
            yield json.dumps({"ok": False, "event": "error", "error": str(exc)}, ensure_ascii=False) + "\n"

    return Response(stream_with_context(generate()), mimetype="application/x-ndjson")


@app.route("/api/ai/status", methods=["GET"])
def ai_status():
    return jsonify({"ok": True, "data": get_ai_status()})


def chat_payload(body):
    data = body.get('data') or {}
    if not isinstance(data, dict):
        raise ValidationError('Dữ liệu hồ sơ phải là object')
    history = body.get('history') or []
    if not isinstance(history, list):
        raise ValidationError('Lịch sử chat phải là danh sách')
    if not isinstance(body.get('question', ''), str) or len(body.get('question', '')) > 2000:
        raise ValidationError('Câu hỏi phải là văn bản tối đa 2000 ký tự')
    if not data:
        return {}
    safe_history = [{'role': row['role'], 'content': row['content'][:2000]}
                    for row in history[-6:] if isinstance(row, dict) and row.get('role') in ('user', 'assistant') and isinstance(row.get('content'), str)]
    return {**data, '_chat_history': safe_history}


@app.route('/api/ai/local-status', methods=['GET'])
def local_ai_status():
    if cloud_mode():
        return jsonify({'ok': True, 'data': {'ready': False, 'local_only': True}})
    from ir_workspace.ai.ai_assistant import _llm_config
    import requests
    config = _llm_config()
    try:
        response = requests.get(config.ollama_base_url + '/api/tags', timeout=2)
        response.raise_for_status()
        models = [m.get('name') for m in response.json().get('models', [])]
        return jsonify({'ok': True, 'data': {'ready': config.ollama_model in models, 'model': config.ollama_model}})
    except (requests.RequestException, ValueError, TypeError):
        return jsonify({'ok': True, 'data': {'ready': False, 'model': config.ollama_model}})


@app.route("/api/cases/<case_id>", methods=["GET"])
def case_detail(case_id):
    payload = load_case(case_id)
    return jsonify({"ok": True, "data": _client_payload(payload)}) if payload else _error_response("Không tìm thấy phân tích", 404)


@app.route("/api/cases/<case_id>/review", methods=["POST"])
@rate_limit(max_requests=30)
def case_review(case_id):
    try:
        body = _json_body()
        payload = review_action(case_id, body.get("action_id"), body.get("decision"), body.get("reviewer"),
                                body.get("reason"), body.get("expected_revision"))
        record_analysis(payload, source="analyst_review")
        return jsonify({"ok": True, "data": _client_payload(payload)})
    except KeyError as exc:
        return _error_response(str(exc), 404)
    except RuntimeError as exc:
        return _error_response(str(exc), 409, "review_conflict")
    except ValueError as exc:
        return _error_response(str(exc))


@app.route("/api/export", methods=["POST"])
@rate_limit(max_requests=30)
def export_report():
    body = _json_body()
    fmt = body.get("format", "json")  # report formats plus SIEM formats
    data = body.get("data")
    if not data:
        return jsonify({"ok": False, "error": "Không có data"}), 400
    if not isinstance(data, dict):
        return _error_response("data phải là object")
    if data.get("case_id"):
        data = load_case(data["case_id"])
        if not data:
            return _error_response("Không tìm thấy bản phân tích trên server", 404)
    if fmt not in {"json", "markdown", "html", "pdf", *SIEM_FORMATS}:
        return _error_response("Format export không được hỗ trợ")
    import datetime

    now = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    export_dir = runtime_reports_dir()
    export_dir.mkdir(parents=True, exist_ok=True)
    if fmt == "markdown":
        path = str(export_dir / f"IR_Report_{now}.md")
        _write_markdown(data, path)
        with open(path, "a", encoding="utf-8") as evidence_report:
            evidence_report.write(research_markdown(data))
    elif fmt == "html":
        path = str(export_dir / f"IR_Report_{now}.html")
        _write_html(data, path)
    elif fmt == "pdf":
        path = str(export_dir / f"IR_Report_{now}.pdf")
        export_payload_pdf(data, path)
    elif fmt in SIEM_FORMATS:
        extension = SIEM_EXTENSIONS[fmt]
        path = str(export_dir / f"SIEM_{fmt}_{now}.{extension}")
        _write_siem(data, fmt, path)
    else:
        path = str(export_dir / f"IR_Report_{now}.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    return jsonify({"ok": True, "path": path, "download_url": "/api/exports/" + Path(path).name})


@app.route("/api/exports/<filename>", methods=["GET"])
def download_export(filename):
    if not re.fullmatch(r"(?:IR_Report|SIEM_[a-z0-9_]+)_[0-9]{8}_[0-9]{6}_[0-9]{6}\.[a-z0-9]+", filename):
        return _error_response("Không tìm thấy báo cáo", 404)
    return send_from_directory(str(runtime_reports_dir()), filename, as_attachment=True)


def _ensure_malware_analysis(data: dict) -> dict:
    existing = data.get("malware_analysis")
    if existing:
        return existing

    threat = data.get("threat", {}) or {}
    file_info = data.get("file") or {}
    network = data.get("network", {}) or {}
    processes = data.get("processes", {}) or {}
    mitre = threat.get("mitre", []) or []
    technique_ids = {str(item.get("id", "")).upper() for item in mitre if item.get("id")}

    proc_names = ", ".join(item.get("name", "") for item in (processes.get("list", []) or [])[:5] if item.get("name"))
    behavior = []
    if any(t.startswith("T1566") for t in technique_ids):
        behavior.append(
            "Dấu hiệu truy cập ban đầu là phishing/attachment theo MITRE T1566; cần đối chiếu email gateway để tìm thư đã phát tán mẫu."
        )
    if any(t.startswith(("T1059", "T1204")) for t in technique_ids):
        behavior.append(
            f"Sau khi được kích hoạt, mẫu thực thi lệnh hoặc script trên Windows; process liên quan quan sát được: {proc_names or 'chưa đủ dữ liệu process'}."
        )
    injected = processes.get("injected", []) or []
    if injected or any(t.startswith("T1055") for t in technique_ids):
        behavior.append(
            f"Mã độc có dấu hiệu process injection vào {', '.join(injected[:5]) or 'process hợp lệ của Windows'}, giúp che giấu hành vi dưới tiến trình tin cậy."
        )
    if any(t.startswith("T1547") for t in technique_ids) or processes.get("registry"):
        behavior.append(
            f"Cơ chế duy trì hiện diện được thể hiện qua {len(processes.get('registry', []) or [])} registry key/autostart artifact."
        )
    if network.get("ips") or network.get("domains") or network.get("urls"):
        behavior.append(
            f"Mẫu có hoạt động C2/tải payload qua mạng: {len(network.get('ips', []) or [])} IP, {len(network.get('domains', []) or [])} domain và {len(network.get('urls', []) or [])} URL được ghi nhận."
        )
    if any(t.startswith("T1486") for t in technique_ids):
        behavior.append(
            "Có hành vi ransomware/mã hóa dữ liệu; ưu tiên cô lập máy và bảo vệ backup offline trước khi phục hồi."
        )
    if not behavior:
        behavior.append(
            "Báo cáo Any.Run chưa đủ tín hiệu để dựng toàn bộ chuỗi hành vi; phần dưới liệt kê các IOC và artifact đã quan sát được."
        )

    spread = []
    filename = file_info.get("name", "")
    if any(t.startswith("T1566") for t in technique_ids):
        spread.append("Vector lây nhiễm ban đầu nhiều khả năng là email phishing có đính kèm hoặc liên kết độc hại.")
    if filename and any(ext in filename.lower() for ext in (".doc", ".docm", ".xls", ".xlsm", ".rtf")):
        spread.append(
            f"File đầu vào `{filename}` là tài liệu Office/RTF, phù hợp kịch bản người dùng mở file rồi macro/script tải payload kế tiếp."
        )
    if any(t.startswith(("T1210", "T1021", "T1133")) for t in technique_ids):
        spread.append(
            "Có dấu hiệu lateral movement/remote service; cần săn tìm host khác có cùng IOC trong log nội bộ."
        )
    joined_net = " ".join((network.get("urls", []) or []) + (network.get("domains", []) or [])).lower()
    if any(ind in joined_net for ind in ("payload", "download", "update", "cdn")):
        spread.append(
            "Các URL/domain có mẫu tên như payload/update/cdn cho thấy malware có thể tải stage tiếp theo từ hạ tầng ngoài."
        )
    if not spread:
        spread.append(
            "Chưa thấy bằng chứng tự lây lan rõ ràng trong dữ liệu sandbox; cần kiểm tra email, proxy, SMB, VPN và EDR để xác định phạm vi thật."
        )

    rows = []
    if file_info:
        rows.append(
            {
                "role": "Mẫu đầu vào",
                "name": file_info.get("name", ""),
                "sha256": file_info.get("sha256", ""),
                "type": file_info.get("type", ""),
            }
        )
    for item in processes.get("dropped", []) or []:
        rows.append(
            {
                "role": "File được drop/tạo mới",
                "name": item.get("name", ""),
                "sha256": item.get("sha256", ""),
                "type": item.get("type", ""),
            }
        )

    origin = []
    if file_info:
        origin.append(
            f"Nguồn quan sát trực tiếp là mẫu được gửi vào sandbox: `{file_info.get('name', '')}` ({file_info.get('type', '') or 'chưa rõ loại file'}), SHA256 `{file_info.get('sha256', '') or 'N/A'}`."
        )
    if network.get("urls"):
        origin.append(
            f"Hạ tầng liên quan gồm các URL đầu tiên: {', '.join(f'`{u}`' for u in network.get('urls', [])[:3])}."
        )
    if network.get("domains"):
        origin.append(
            f"Domain liên quan: {', '.join(f'`{d}`' for d in network.get('domains', [])[:5])}. Cần tra WHOIS/passive DNS/threat intel để xác định chủ thể vận hành."
        )
    origin.append(
        "Lưu ý: sandbox chỉ chứng minh nguồn/hạ tầng quan sát được trong phiên chạy, không đủ để quy kết quốc gia hoặc nhóm APT nếu thiếu threat intelligence độc lập."
    )

    return {
        "behavior": behavior,
        "spread": spread,
        "affected_files": rows,
        "origin": origin,
    }


def _write_markdown(data: dict, path: str):
    import datetime

    t = data.get("threat", {})
    f = data.get("file") or {}
    p = data.get("playbook", {})
    ma = _ensure_malware_analysis(data)
    ev = data.get("ir_evaluation", {}) or {}
    lines = [
        f"# Báo Cáo Phản Ứng Sự Cố – {p.get('malware_name','')}",
        f"",
        f"> **Ngày tạo:** {datetime.datetime.now().strftime('%d/%m/%Y %H:%M')}  ",
        f"> **Mức độ:** `{p.get('severity','')}`  ",
        f"> **Any.Run:** {data.get('analysis_url','')}",
        f"",
        f"## Tổng quan",
        f"",
        f"| | |",
        "|---|---|",
        f"| Tên mã độc | {p.get('malware_name','')} |",
        f"| Verdict | {t.get('verdict','')} |",
        f"| Threat Level | {t.get('threat_level','')}/4 |",
        f"| OS | {data.get('os_env','')} |",
    ]
    if f:
        lines += ["", "## File", "", f"| MD5 | `{f.get('md5','')}` |", f"| SHA256 | `{f.get('sha256','')}` |"]
    lines += [
        "",
        "## Phân tích chi tiết mã độc",
        "",
        "### Cách mã độc hoạt động",
        *[f"- {item}" for item in ma.get("behavior", [])],
        "",
        "### Cách lây lan / vector xâm nhập",
        *[f"- {item}" for item in ma.get("spread", [])],
        "",
        "### File bị nhiễm hoặc bị tạo/drop",
        "",
        "| Vai trò | File | SHA256 | Loại |",
        "|---|---|---|---|",
        *[
            f"| {row.get('role','')} | `{row.get('name','')}` | `{row.get('sha256','') or 'N/A'}` | {row.get('type','') or 'N/A'} |"
            for row in ma.get("affected_files", [])
        ],
        "",
        "### Nguồn gốc và hạ tầng liên quan",
        *[f"- {item}" for item in ma.get("origin", [])],
        "",
    ]
    lines += [
        "",
        "## MITRE ATT&CK",
        "",
        "| ID | Technique | Tactic |",
        "|---|---|---|",
        *[f"| {m['id']} | {m['name']} | {m['tactic']} |" for m in t.get("mitre", [])],
        "",
        "## IR Playbook",
        "",
        "### Đánh giá kết quả tự động hóa",
        "",
        f"- **Readiness score:** {ev.get('readiness_score', 'N/A')}%",
        f"- **Tổng IOC:** {ev.get('ioc_count', 'N/A')}",
        f"- **MITRE techniques:** {ev.get('mitre_count', 'N/A')}",
        f"- **Hunting queries:** {ev.get('hunting_queries', 'N/A')}",
        f"- **Detection outputs:** {', '.join(ev.get('detection_outputs', []) or [])}",
        "",
        "### Ma trận đánh giá mức độ",
        "",
        f"- **Risk score:** {p.get('severity_score', {}).get('score', 'N/A')}/100",
        f"- **Recommended severity:** {p.get('severity_score', {}).get('recommended_severity', 'N/A')}",
        "",
        "### Timeline điều tra",
        "",
        "| Bước | Giai đoạn | Sự kiện | Bằng chứng | MITRE | Hành động IR |",
        "|---|---|---|---|---|---|",
        *[
            f"| {row.get('step')} | {row.get('stage')} | {row.get('event')} | `{row.get('evidence')}` | {row.get('mitre') or 'N/A'} | {row.get('ir_action')} |"
            for row in p.get("timeline", [])
        ],
        "",
        "### Scope & Threat Hunting",
        "",
        "| Ưu tiên | Nguồn log | Câu hỏi | Query |",
        "|---|---|---|---|",
        *[
            f"| {row.get('priority')} | {row.get('data_source')} | {row.get('question')} | `{row.get('query')}` |"
            for row in p.get("scope_hunting", [])
        ],
        "",
    ]
    for a in p.get("actions", []):
        lines += [f"### {a['title']}", "", a["description"], ""]
        lines += [
            f"- **Owner:** {a.get('owner', 'N/A')}",
            f"- **SLA:** {a.get('sla', 'N/A')}",
            f"- **Status:** {a.get('status', 'pending')}",
            "",
        ]
        if a.get("commands"):
            lines += ["```powershell", *a["commands"], "```", ""]
        if a.get("evidence_required"):
            lines += ["**Bằng chứng cần lưu:**", *[f"- {item}" for item in a.get("evidence_required", [])], ""]
    lines += [
        "",
        "## IOC Blocklist",
        "",
        "**IPs:** " + ", ".join(p.get("ioc_blocklist", {}).get("ip_addresses", [])[:20]),
        "",
        "**Domains:** " + ", ".join(p.get("ioc_blocklist", {}).get("domains", [])[:20]),
    ]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def _write_html(data: dict, path: str):
    Path(path).write_text(build_html_report(data), encoding="utf-8")


def _write_siem(data: dict, fmt: str, path: str):
    Path(path).write_text(build_siem_export(data, fmt), encoding="utf-8")


if __name__ == "__main__":
    print("=== AnyRun IR Tool Web GUI ===")
    port = int(os.getenv("PORT", "5000"))
    print(f"Truy cập: http://localhost:{port}")
    app.run(debug=False, port=port, host="127.0.0.1")
