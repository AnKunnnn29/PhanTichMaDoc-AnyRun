# Bản đồ code: đọc theo thứ tự nào

Tài liệu này để đọc code nhanh khi demo và vấn đáp. Mỗi file quan trọng cũng có dòng `# [ĐỌC CODE]` ở đầu file.

## 1. Luồng một lần phân tích

Báo cáo Any.Run đi qua `run_pipeline()` trong `ir_workspace/analysis/analysis_pipeline.py`, theo 6 bước:

| Bước | Việc làm | File chính | Mục báo cáo |
|---|---|---|---|
| 1 | Kiểm tra đầu vào, tách thành evidence và observable | `core/validation.py`, `analysis/evidence.py` | 3.3 |
| 2 | Hồ sơ mạng từng đích, tra uy tín (tùy chọn) | `integrations/network_intel.py` | 3.4 |
| 3 | Luật: tác động, chuỗi hành vi, ATT&CK, phân tích sâu | `analysis/impact_analysis.py`, `mitre_mapping.py`, `deep_analysis.py` | 3.4 |
| 4 | Playbook mẫu NIST + hành động riêng của ca, lọc đích không được chặn | `analysis/incident_response.py`, `remediation.py`, `ai/response_policy.py` | 3.6 |
| 5 | Hai AI Agent diễn giải, kiểm chứng trích dẫn | `ai/analysis_agent.py`, `ai/case_agent.py` | 3.5 |
| 6 | Gói kết quả vào `result.research`, lưu hồ sơ | `storage/case_store.py`, `storage/history_store.py` | 3.6 |

Sau đó chuyên viên duyệt từng hành động (`/api/cases/<id>/review`) và xuất báo cáo (`reporting/`).

## 2. Các tầng của dự án

| Thư mục | Vai trò |
|---|---|
| `app.py` | Flask, các đường `/api/...`; chỉ nhận request và trả JSON |
| `ir_workspace/integrations/` | Nói chuyện với nguồn ngoài: Any.Run, Triage, VirusTotal, nhập Results.md/HTML |
| `ir_workspace/analysis/` | Luật tất định, không gọi AI |
| `ir_workspace/ai/` | Hai agent, chat hỏi đáp, chính sách an toàn |
| `ir_workspace/storage/` | SQLite lưu hồ sơ và quyết định duyệt; lịch sử cục bộ |
| `ir_workspace/reporting/` | Xuất Markdown, HTML, PDF, JSON và quy tắc SIEM |
| `ir_workspace/core/` | Kiểm tra dữ liệu đầu vào |
| `ir_workspace/demo/` | Dữ liệu mẫu WannaCry, RedLine để demo |
| `ir_workspace/cli/`, `scripts/` | Công cụ dòng lệnh và script thực nghiệm (không chạy khi dùng web) |
| `static/`, `templates/index.html` | Giao diện một trang; mỗi màn hình có file `.js` riêng |

## 3. Giao diện: màn hình nào do file nào vẽ

| Màn hình | File |
|---|---|
| Điều hướng giữa các trang | `navigation.js` |
| Tổng quan, Lịch sử | `workspace.js` |
| Bắt đầu, dải quy trình | `guide.js`, `flow-ui.js` |
| Nhập dữ liệu, kết quả cơ bản, gọi API | `app.js` |
| Kết quả phân tích: diễn biến, tác động | `investigation.js`, `attack-sim.js` (mô phỏng theo thời gian), `process-tree.js`, `mitre-matrix.js`, `deep-analysis.js` |
| Kết quả của agent điều tra | `agent-workbench.js` |
| Kế hoạch khắc phục và duyệt | `playbook-ui.js`, `response.js` |
| Bằng chứng nguồn | `evidence-ui.js` |
| Kết quả thực nghiệm | `experiment.js` |
| Chat trợ lý, giao diện sáng/tối | `chatbox.js`, `theme.js` |

## 4. Ba ý cần nhớ khi bị hỏi

1. **Vì sao tin được kết quả của agent?** `validate_findings()` (agent IOC) và `validate_assessment()` (agent hồ sơ) loại mọi nhận định trích evidence chưa đọc; mô hình lỗi hoặc hết hạn thì dùng kết quả của luật.
2. **Vì sao không tự chặn địa chỉ?** `response_policy.py` đưa hạ tầng hợp lệ và địa chỉ nội bộ vào danh sách không chặn; mọi hành động đều chờ chuyên viên duyệt.
3. **Vì sao file `ai_assistant.py`, `reporter.py` lớn?** Chúng gom nhiều khuôn văn bản (câu trả lời, HTML) ở một chỗ; logic chính nằm ở các file nhỏ hơn trong `analysis/`.
