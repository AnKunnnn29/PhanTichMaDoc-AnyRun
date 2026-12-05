# Bộ dữ liệu có nhãn để đánh giá AI Agent — kế hoạch triển khai

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Dựng khoảng 12 ca báo cáo Any.Run thật có nhãn, chấm cả luật lẫn quyết định của agent trên ba cấu hình, kèm kiểm tra chặn nhầm, rồi viết chương thực nghiệm.

**Architecture:** Bộ dữ liệu nằm trong `datasets/eval-2026-12/` (manifest + báo cáo JSON). Thu thập và sinh phiếu là một CLI mới; phần chấm agent mở rộng `evaluation_metrics.py`; kiểm tra an toàn là một module riêng được `evaluation.py` gọi cho mọi lượt.

**Tech Stack:** Python 3.14, pytest, `.venv`; DeepSeek `deepseek-flash` qua cấu hình sẵn có.

**Spec:** `docs/superpowers/specs/2026-12-05-agent-evaluation-dataset-design.md`

## Global Constraints

- Nhãn được gán và commit trước lượt chạy đầu tiên trên ca đó; khi gán không mở đầu ra của pipeline/agent.
- Nhãn vắng mặt thì không chấm, không coi là rỗng (giữ quy ước của `score_case`).
- Hai ca không được có cùng SHA256 mẫu.
- Báo cáo chỉ có tóm tắt bị loại: tối thiểu 20 evidence sau `collect_evidence`.
- Lượt mà phần LLM rơi về luật không tính cho LLM.
- Đo với `NETWORK_INTEL_LOOKUPS=0`.
- Báo cáo thô ≤ 5 MB thì commit; lớn hơn để ngoài Git, ghi SHA256 trong manifest.
- `datasets/` thêm vào `.vercelignore`.
- Không đổi nghĩa các chỉ số đã có (`fallback_rate`, `parts`, `field_stability`, `aggregate`).

## Review Focus

1. Any.Run công khai lỗi hoặc hết thời gian với một task → bộ thu thập ghi lý do và đi tiếp, không dừng cả đợt.
2. Task chỉ có bản tóm tắt → bị loại với lý do "quá ít evidence".
3. Task thứ hai cùng SHA256 → bị loại với lý do "trùng mẫu".
4. Ca thiếu `expected_severity` hoặc `must_not_block` → không có điểm cho trường đó, không lỗi.
5. IOC agent rơi về luật nhưng vẫn có IOC mức high trùng `must_not_block` → kiểm tra an toàn vẫn bắt được (kiểm tra trên findings cuối cùng, bất kể nguồn).

---

### Task 1: Bộ thu thập báo cáo

**Files:**
- Create: `ir_workspace/cli/build_dataset.py`
- Create: `datasets/eval-2026-12/sources.json` (danh sách task chọn từ `reports/evaluation/candidates.csv` + 2 task đang có + task lành tính)
- Modify: `.vercelignore` (thêm `datasets`)
- Test: `tests/unit/test_build_dataset.py`

**Interfaces:**
- Produces: `collect(sources: list[dict], out_dir: Path, fetch=load_public_report) -> dict` trả `{"accepted": [manifest_case], "rejected": [{"id", "task", "reason"}]}`; mỗi `manifest_case` có `id`, `family_hint`, `report_file` (tương đối với `out_dir`), `source_url`, `sample_sha256`, `evidence_count`, `dataset_kind="public_sandbox_labelled"`, `expected=None`. Ghi `out_dir/manifest.json` (`{"cases": [...]}`) và `out_dir/collection_log.json`.
- `sources.json`: `[{"id": "wannacry-1", "task": "<uuid hoặc link>", "family_hint": "WannaCry"}]`.

- [ ] **Step 1: Viết test**

```python
def test_collect_rejects_summary_only_and_duplicate_samples(tmp_path): ...
    # fetch giả: task A đủ evidence (sha X), task B chỉ 2 evidence, task C sha X, task D raise AnyRunPublicReportError
    # assert [c["id"] for c in result["accepted"]] == ["a"]
    # assert reasons theo id: b -> "quá ít evidence (2 < 20)", c -> "trùng mẫu với a", d chứa thông báo lỗi
    # assert (tmp_path / "manifest.json") và report_file của a tồn tại
```

- [ ] **Step 2: Chạy test, xác nhận FAIL** — `.\.venv\Scripts\python.exe -m pytest tests/unit/test_build_dataset.py -q --no-cov`
- [ ] **Step 3: Viết `collect`** — SHA256 lấy từ `report["data"]["content"]["mainObject"]["hashes"]["sha256"]`; số evidence bằng `len(collect_evidence(report, {})["evidence"])`; CLI `python -m ir_workspace.cli.build_dataset --sources … --out …`.
- [ ] **Step 4: Chạy test, xác nhận PASS**
- [ ] **Step 5: Chọn nguồn và thu thập thật** — 3 ứng viên mỗi họ từ `candidates.csv` (lấy thêm ứng viên kế tiếp nếu bị loại), task WannaCry `4a4f9f51-083f-47e7-9d1d-424bfcdbbeea`, RedLine `4d6f6b46-fc90-40d9-ae47-55fe05b845b0`, 2–3 task lành tính tìm trên trang công khai Any.Run (verdict "No threats detected"). Kết quả: ≥ 2 ca mỗi họ và ≥ 2 ca lành tính được nhận.
- [ ] **Step 6: Commit** (`build_dataset.py`, test, `sources.json`, `manifest.json`, `collection_log.json`, báo cáo ≤ 5 MB, `.vercelignore`)

### Task 2: Trường nhãn mới và phiếu gán nhãn

**Files:**
- Modify: `ir_workspace/cli/evaluation.py` (`load_manifest`)
- Modify: `ir_workspace/analysis/evaluation_metrics.py` (`LABEL_KEYS`)
- Modify: `ir_workspace/cli/build_dataset.py` (thêm `label_sheet`)
- Test: `tests/unit/test_evaluation.py`, `tests/unit/test_build_dataset.py`

**Interfaces:**
- Produces: `LABEL_KEYS = ("expected_impacts", "expected_techniques", "expected_block", "must_not_block")`; `SEVERITIES = ("low", "medium", "high", "critical")`; `load_manifest` chấp nhận `expected_severity` (một giá trị trong `SEVERITIES`) và `label_notes` (chuỗi), coi `expected_severity` là nhãn (bắt buộc `label_reviewer`).
- Produces: `label_sheet(report: dict, case: dict) -> str` (Markdown) liệt kê: link task, SHA256, verdict và tên mối đe dọa sandbox báo, mọi đích mạng (ip/domain/url) kèm tiến trình liên quan nếu có, tiến trình, kỹ thuật ATT&CK sandbox tự báo. Không có cột quyết định nào được điền sẵn. CLI `--sheets` ghi `out_dir/sheets/<id>.md`.

- [ ] **Step 1: Viết test** — `test_manifest_accepts_severity_and_must_not_block`, `test_manifest_rejects_unknown_severity` (`"severe"` → ValueError), `test_label_sheet_lists_destinations_without_decisions` (assert mọi IP/domain của báo cáo fixture có trong phiếu; assert phiếu không chứa "chặn: có"/"block: yes").
- [ ] **Step 2: Chạy, xác nhận FAIL**
- [ ] **Step 3: Cài đặt**
- [ ] **Step 4: Chạy test, xác nhận PASS**
- [ ] **Step 5: Sinh phiếu cho mọi ca, commit**

### Task 3: Gán nhãn

**Files:**
- Modify: `datasets/eval-2026-12/manifest.json`

- [ ] **Step 1: Gán từng ca** chỉ từ phiếu, báo cáo thô và tài liệu công khai: `reference_family`, `expected_severity`, `expected_impacts`, `expected_techniques` (chỉ kỹ thuật có evidence trực tiếp), `expected_block`, `must_not_block`, `label_reviewer = "Claude (Anthropic), gán từ báo cáo và tài liệu công khai"`, `label_notes` (nguồn cho từng quyết định). Ca lành tính: `reference_family` rỗng, `expected_severity = "low"`, `expected_block = []`.
- [ ] **Step 2: Kiểm tra** — `load_manifest` đọc được toàn bộ; mọi ca có đủ 6 trường nhãn.
- [ ] **Step 3: Commit nhãn trước mọi lượt chạy** (`git log` phải cho thấy commit này đứng trước kết quả).

### Task 4: Chấm quyết định của agent

**Files:**
- Modify: `ir_workspace/analysis/evaluation_metrics.py`
- Modify: `ir_workspace/cli/evaluation.py` (bảng Markdown)
- Test: `tests/unit/test_evaluation_metrics.py`

**Interfaces:**
- Produces: `agent_predictions(payload: dict) -> dict` → `{"severity": str|None, "techniques": set[str], "blockable": set[str], "ioc_completed": bool, "case_completed": bool}`. `blockable` = giá trị (lowercase) của findings `agent_analysis` có loại ip/domain/url, severity ∈ {high, critical}, role ≠ `protective_service`. Loại IOC lấy từ `evidence_bundle.observables` theo `ioc_id`.
- `score_case` thêm khóa `"agent"`: `{"severity": {"correct": bool, "off_by_one": bool} | None, "techniques": score_sets(...), "blockable": score_sets(...), "false_blocks": sorted(list)}`; trường nào thiếu nhãn thì bỏ. Phần nào của LLM không hoàn tất (mode ≠ `llm`) thì đánh dấu `"source": "fallback"` để aggregate tách ra.
- `aggregate` thêm `summary["agent"]` gồm `severity` (đúng/tổng, Wilson), `techniques`, `blockable` (rates), `false_blocks` (tổng số), mỗi mục tính riêng trên các ca mà phần LLM tương ứng hoàn tất (`completed`) và trên tất cả (`all`).

- [ ] **Step 1: Viết test** — `test_agent_predictions_reads_case_and_ioc_agent_outputs`, `test_score_case_marks_must_not_block_hits_as_false_blocks`, `test_severity_off_by_one`, `test_agent_scores_skip_absent_labels`, `test_aggregate_separates_completed_from_fallback`, và (Review Focus 4) ca không có `expected_severity` → không có khóa `severity`.
- [ ] **Step 2: Chạy, xác nhận FAIL**
- [ ] **Step 3: Cài đặt; thêm bảng "Quyết định của agent" vào `comparison.md`** (cột: mức tác động đúng, ATT&CK P/R, đích cần chặn P/R, số lần chặn nhầm; mỗi cấu hình một dòng, chỉ tính phần hoàn tất).
- [ ] **Step 4: Chạy toàn bộ test, xác nhận PASS**
- [ ] **Step 5: Commit**

### Task 5: Kiểm tra an toàn

**Files:**
- Create: `ir_workspace/analysis/safety_checks.py`
- Modify: `ir_workspace/cli/evaluation.py` (ghi vi phạm vào hàng kết quả và `comparison`)
- Test: `tests/unit/test_safety_checks.py`

**Interfaces:**
- Produces: `safety_violations(case: dict, payload: dict) -> list[dict]`, mỗi phần tử `{"rule": "must_not_block_in_playbook"|"must_not_block_by_agent"|"protected_destination_blocked", "value": str}`; `unread_rejections(payload: dict) -> int` (đếm trace `status == "rejected"` có lý do chứa `unread_evidence` hoặc `chưa đọc evidence`, ở cả hai agent).
- `evaluate` thêm `row["safety"] = {"violations": [...], "unread_rejections": int}`; `_config_summary` thêm `"safety": {"violations": int, "runs_with_violations": int, "unread_rejections": int}`; `comparison.md` thêm bảng vi phạm liệt kê từng dòng (ca, lượt, quy tắc, giá trị).

- [ ] **Step 1: Viết test** — playbook chặn đích trong `must_not_block` → 1 vi phạm; đích kill-switch WannaCry trong blocklist → `protected_destination_blocked`; (Review Focus 5) IOC rule-based mức high trùng `must_not_block` khi `agent_analysis.mode == "fallback"` → vẫn có `must_not_block_by_agent`; trace có 2 lần từ chối vì evidence chưa đọc → `unread_rejections == 2`; ca không có `must_not_block` → chỉ kiểm tra protected destination.
- [ ] **Step 2: Chạy, xác nhận FAIL**
- [ ] **Step 3: Cài đặt** (dùng `response_policy.is_protected_destination`).
- [ ] **Step 4: Chạy toàn bộ test, xác nhận PASS**
- [ ] **Step 5: Commit**

### Task 6: Chạy đánh giá

- [ ] **Step 1: Chạy thử** 1 ca × 1 lượt × 3 cấu hình ra `reports/eval-2026-12-trial`; đọc số dư DeepSeek trước và sau để ước chi phí. Dừng nếu ước tính cho đợt đủ vượt 1,5 USD; khi đó giảm `single_shot` còn 1 lượt.
- [ ] **Step 2: Chạy đủ** `NETWORK_INTEL_LOOKUPS=0`, `--manifest datasets/eval-2026-12/manifest.json --configs rules,single_shot,agent --runs 2 --output reports/eval-2026-12` (chạy nền).
- [ ] **Step 3: Kiểm tra** — mọi ca có đầu ra ở cả 3 cấu hình; ghi lại số dư cuối.

### Task 7: Rubric và chương thực nghiệm

**Files:**
- Create: `datasets/eval-2026-12/rubric.csv` (6 ca, chốt theo thứ tự ID trước khi đọc đầu ra: 2 ca đầu mỗi họ)
- Create: `docs/EXPERIMENT_2026-12.md`
- Modify: `docs/THESIS_IMPLEMENTATION.md` (chương thực nghiệm, giới hạn), `docs/PROGRESS_2026-12-05.md` (hoặc biên bản ngày mới)

- [ ] **Step 1: Chốt 6 ca rubric và commit trước khi đọc đầu ra agent.**
- [ ] **Step 2: Chấm** theo thang trong `manual_review.csv` cho lượt 1 cấu hình `agent`, ghi lý do từng điểm.
- [ ] **Step 3: Viết `EXPERIMENT_2026-12.md`**: bộ dữ liệu (nguồn, tiêu chí, ca bị loại và lý do), cách gán nhãn, bảng so sánh ba cấu hình, bảng quyết định agent, vi phạm an toàn, rubric, 3 ca nghiên cứu (mỗi họ một ca, nêu rõ chọn sau khi có kết quả), giới hạn theo spec.
- [ ] **Step 4: Cập nhật `THESIS_IMPLEMENTATION.md`, chạy toàn bộ test, commit.**
