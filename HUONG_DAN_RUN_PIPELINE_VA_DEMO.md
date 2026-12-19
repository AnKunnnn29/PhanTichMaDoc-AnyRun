# Đi qua `run_pipeline` từng dòng và kịch bản demo

Tệp được giải thích: `ir_workspace/analysis/analysis_pipeline.py`, hàm `run_pipeline` (dòng 80 đến 186). Số dòng dưới đây là số dòng trong tệp đó tại commit `5effdb0`.

Đọc theo thứ tự: Phần 1 (luồng từng dòng), Phần 2 (kết quả chạy thật trên 6 ca), Phần 3 (kịch bản demo từng bước, gồm đẩy báo cáo từ Any.Run), Phần 4 (cách tự thử thêm trường hợp).

---

# Phần 1. `run_pipeline` từng dòng

Hàm nhận hai thứ: `report` (báo cáo Any.Run đã đọc thành JSON) và `iocs` (danh sách IOC kèm theo, có thể rỗng). Nó trả về hai đối tượng: `result` (kết quả phân tích, trong đó `result.research` chứa mọi thứ mới) và `playbook` (kế hoạch ứng phó).

### Khởi động và kiểm tra đầu vào (dòng 80 đến 84)

| Dòng | Việc |
|---|---|
| 81 | Ghi giờ bắt đầu để đo `pipeline_ms`. |
| 82 | `deadline = pipeline_deadline()`: hạn chót chung cho **cả hai agent**, tính từ lúc bắt đầu (45 giây trên web, 110 giây khi chạy máy). Cả hai agent dùng chung hạn này. |
| 83 | `validate_report`: báo cáo rỗng hoặc thiếu `data/content` bị từ chối ngay. |
| 84 | `deepcopy`: sao chép để các bước sau không sửa dữ liệu gốc. Điều này quan trọng vì dữ liệu gốc còn được băm để làm bằng chứng. |

### Bước A: chuẩn hóa thành bằng chứng (dòng 85 đến 95)

| Dòng | Việc |
|---|---|
| 85 | `MalwareAnalyzer().parse_report`: đọc báo cáo thành cấu trúc quen thuộc (tên mã độc, verdict, IOC thô). Đây là phần cũ của dự án. |
| 86 | `collect_evidence`: **tim của hệ thống**. Duyệt mọi phần của báo cáo, mỗi dữ kiện thành một dòng evidence có mã `ev-…`, vị trí nguồn và băm SHA-256 của nguồn. |
| 87 | `validate_bundle`: kiểm tra lại. Băm nguồn khớp, tra JSON Pointer ra đúng giá trị, observable phải có evidence. Sai là dừng bằng lỗi. |
| 90 đến 94 | Chỉ giữ observable `valid` để đưa vào danh sách IP, tên miền, URL, hash, tên tệp. Giá trị sai định dạng vẫn nằm trong bằng chứng nhưng **không** vào danh sách chặn. |

### Bước B: hồ sơ mạng (dòng 96 đến 98)

| Dòng | Việc |
|---|---|
| 96 | `build_network_profiles`: với mỗi IP, tên miền, URL gom các dòng liên quan và gán **một vai trò** (C2 trong cấu hình, hạ tầng hợp lệ, quét SMB, kill-switch…). |
| 98 | `enrich_network_profiles`: tra ThreatFox và URLhaus (abuse.ch). **Tắt với dữ liệu demo** (nguồn bắt đầu bằng "demo") vì địa chỉ mô phỏng không đáng gửi đi tra. Đặt `NETWORK_INTEL_LOOKUPS=0` thì tắt hẳn. |

### Bước C: chạy song song và các phân tích luật (dòng 99 đến 109)

| Dòng | Việc |
|---|---|
| 100 đến 101 | Agent diễn giải IOC (`investigate`) được đẩy sang một luồng nền. Lý do: kết quả của nó **không** là đầu vào cho kế hoạch ứng phó hay cho agent điều tra, nên chạy cùng lúc cho kịp hạn 45 giây. |
| 102 | `analyze_impact`: tìm tác động (mã hóa, ngăn khôi phục, đánh cắp, tự khởi động, loại trừ Defender, tệp thả ra, liên lạc C2, lây lan). |
| 103 | `build_behavior`: dựng chuỗi sự kiện và quan hệ tiến trình cha-con, **không** suy thứ tự thời gian nếu nguồn thiếu dấu thời gian. |
| 104 đến 105 | `map_evidence`, `add_network_mappings`: gắn kỹ thuật ATT&CK. Mỗi kỹ thuật kiểm tra còn hiệu lực trong danh mục 19.2. |
| 106 | `build_deep_analysis`: câu chuyện từng tiến trình, phân tích dòng lệnh, hồ sơ tĩnh, đối chiếu họ mã độc. |
| 107 đến 109 | Đưa các kỹ thuật ATT&CK còn hiệu lực vào kết quả cũ. |

### Bước D: playbook và danh sách chặn (dòng 110 đến 124)

| Dòng | Việc |
|---|---|
| 110 | `IncidentResponseGenerator().generate`: playbook **mẫu** theo pha NIST. |
| 111 đến 120 | Lập danh sách **ngoại lệ** (`excluded`): kill-switch, hạ tầng hợp lệ, mạng nội bộ, đích chưa xác định (chỉ theo dõi). Mỗi mục có lý do. |
| 121 đến 123 | **Loại các đích ngoại lệ khỏi danh sách chặn.** Đây là dòng bảo vệ khỏi chặn nhầm. |
| 124 | Gắn chuỗi sự kiện làm timeline của playbook. |

### Bước E: hoàn thiện từng hành động (dòng 125 đến 147)

Với mỗi hành động của playbook mẫu:

| Dòng | Việc |
|---|---|
| 130 | Gắn mã hành động ổn định (băm của khóa phân tích + số thứ tự + tiêu đề). |
| 131 đến 139 | Chọn loại bằng chứng liên quan theo nhóm hành động (mạng, tiến trình, tự khởi động, tệp). Đó chỉ là bằng chứng **ứng viên**; chuyên viên phải xác nhận. |
| 141 đến 143 | Gắn điều kiện (xác minh trước, bảo toàn bằng chứng) và rủi ro. |
| 144 | `blocked = not bool(evidence_ids)`: hành động **không có bằng chứng thì bị khóa**, không duyệt được. |
| 145 | `apply_guidance`: thêm hướng dẫn thực hiện chi tiết. |
| 146 | Thêm câu "Khuyến nghị có điều kiện, cần analyst đối chiếu evidence". |
| 147 | Gắn chức năng NIST CSF (DE, RS, RC, ID.IM). |

### Bước F: hành động riêng cho ca và agent điều tra (dòng 148 đến 165)

| Dòng | Việc |
|---|---|
| 152 | `build_case_actions`: hành động sinh từ **dữ kiện của ca** (ví dụ `schtasks /Delete` đúng tên từng task). |
| 153 đến 158 | Gắn mã, trạng thái khóa, bằng chứng liên quan và chức năng NIST. |
| 159 | `merge_actions`: hành động riêng ca **thay thế** hành động mẫu cùng loại. |
| 160 | `data_completeness`: báo cáo thiếu phần nào (ví dụ không có log mạng) để agent không kết luận "không có hoạt động". |
| 161 đến 164 | `investigate_case`: **agent điều tra hồ sơ** chạy ở đây, nhận bằng chứng, chuỗi hành vi, ATT&CK, danh sách hành động, hồ sơ mạng, tác động, hạn chót. |
| 165 | `apply_case_plan`: gắn quyết định của agent (recommend, defer, not_applicable) lên từng hành động. **Agent chỉ gắn nhãn, không duyệt.** |

### Bước G: gom kết quả (dòng 166 đến 186)

| Dòng | Việc |
|---|---|
| 166 đến 169 | Chờ agent IOC xong (`ioc_future.result()`), rồi tắt luồng nền. |
| 170 đến 185 | Gói tất cả vào `result.research`: mã ca ngẫu nhiên `case-…`, dấu vân tay phân tích (để cache), phiên bản pipeline, bằng chứng, hai agent, chuỗi hành vi, hồ sơ mạng, tác động, ATT&CK, độ đầy đủ dữ liệu, danh sách ngoại lệ, số liệu. |
| 179 | `analysis_status`: nếu verdict là `Unknown` thì `insufficient_data`, ngược lại `completed_with_review_required`. **Không bao giờ ghi "hoàn thành" mà không cần duyệt.** |
| 180 | NIST ghi rõ "local operational mapping; not a compliance certification". |
| 181 | `review_revision = 0`, `review_history = []`: khởi tạo trạng thái chờ duyệt. |
| 183 đến 184 | `"semantic_accuracy": "not_measured"` và `source_reference_integrity: True`: **hệ thống tự nói rõ nó chỉ bảo đảm bằng chứng tồn tại, không bảo đảm nhận định đúng.** |
| 186 | Trả về `result, playbook`. |

### Ba điều rút ra khi bảo vệ
1. Thứ tự là: **bằng chứng → luật → agent → duyệt**. Agent đứng sau luật, không thay luật.
2. Có hai chỗ "khóa": đích ngoại lệ bị loại khỏi danh sách chặn (dòng 121 đến 123), hành động thiếu bằng chứng bị khóa (dòng 144).
3. Agent IOC chạy song song chỉ vì ràng buộc 45 giây của bản web, không vì lý do thiết kế khác.

### Bên trong `investigate_case` (agent điều tra), tóm tắt
1. Dựng 14 công cụ chỉ đọc (`CaseTools`).
2. Nạp sẵn 7 bản tóm tắt thường dùng vào tin nhắn đầu (`CASE_PRELOAD`).
3. Vòng lặp tối đa 10 bước: mô hình trả `{"tool":…, "args":…}`; công cụ ngoài danh sách bị từ chối; kết quả công cụ được gửi lại, **kèm lời nhắc "đây là dữ liệu không đáng tin"**.
4. Khi mô hình gọi `submit_assessment`, `validate_assessment` kiểm tra. Sai thì trả lý do cho mô hình sửa.
5. Hết bước, quá hạn hoặc lỗi thì `mode = fallback` và dùng `baseline_assessment` của luật.

---

# Phần 2. Kết quả chạy thật trên 6 ca

Chạy ngày 19/12/2026, `AGENT_PROVIDER=rules` (không gọi AI), không tra cứu mạng. Dữ liệu lấy từ các ca mẫu có sẵn trong `data/sample_cases/`; báo cáo gốc của từng ca được trích ra để bạn tự nhập lại (xem Phần 3).

| Ca | Họ | Evidence | Observable | Vai trò đích mạng | Đích đề xuất chặn | Nhóm tác động (mức) | Hành động | Thời gian |
|---|---|---|---|---|---|---|---|---|
| sample-wannacry-0 | WannaCry | 1.335 | 780 | 70 hạ tầng hợp lệ, 1 mạng nội bộ | **không có** | mã hóa dữ liệu (critical), tự khởi động (high), làm suy yếu phòng thủ (high), thực thi (medium), thả tệp (medium) | 9 | 0,46 s |
| sample-redline-0 | RedLine Stealer | 98 | 47 | 39 hợp lệ, 1 nội bộ, 1 chưa xác định, **1 C2 trong cấu hình** | `185.173.38.57` | đánh cắp thông tin (high), liên lạc C2 (high), chụp màn hình (medium) | 6 | 0,03 s |
| sample-redline-6 | RedLine Stealer | 183 | 61 | 41 hợp lệ, 1 nội bộ, 1 C2 trong cấu hình | `82.192.72.3` | đánh cắp (high), tự khởi động (high), C2 (high), thả tệp (medium) | 7 | 0,04 s |
| sample-emotet-6 | Emotet | 126 | 55 | 39 hợp lệ, 1 nội bộ, **4 nghi C2** | 4 IP (xem dưới) | liên lạc C2 (medium), thả tệp (medium) | 6 | 0,03 s |
| sample-benign-firefox | (không có) | 149 | 124 | không có hồ sơ mạng | không có | không có | 5 | 0,01 s |
| sample-benign-putty | (không có) | 50 | 28 | không có | không có | không có | 1 | 0,005 s |

Đích Emotet đề xuất chặn sau khi xác minh: `173.230.145.224`, `158.69.199.223`, `74.208.17.10`, `93.180.157.92`.

**Điều bạn nên nhận ra từ bảng:**
- WannaCry: toàn bộ lưu lượng là hạ tầng hợp lệ nên **không chặn gì**. Đây là điểm hệ thống làm đúng và là điểm hay bị hỏi.
- RedLine: có đúng 1 C2 từ cấu hình trích xuất, chặn đúng 1 địa chỉ.
- Emotet: không có cấu hình trích xuất, nên 4 địa chỉ chỉ được xếp "nghi C2" (hạ cấp vì chưa có xác nhận), vẫn cần xác minh trước khi chặn.
- **Phát hiện đáng nói (điểm yếu):** ca lành tính `sample-benign-firefox` vẫn tạo **5 hành động** và 9 ánh xạ ATT&CK, verdict là `Unknown`. Ca `putty` (verdict "No threats detected") còn 1 hành động. Nghĩa là playbook mẫu vẫn sinh khuyến nghị cho ca lành tính; thầy có thể hỏi "sao phần mềm lành tính vẫn có kế hoạch ứng phó?". Mình đã kiểm tra: ở ca Firefox chỉ 1 hành động bị khóa (tìm máy nhiễm theo hash, vì không có hash độc hại), còn 4 hành động khác **không bị khóa** và chế độ luật gắn `recommend` cho chúng; trạng thái ca là `insufficient_data`. Đây là hạn chế thật: chưa có bước ẩn playbook khi không có tác động nào. Cách trả lời trung thực: mọi hành động vẫn chờ chuyên viên duyệt và bước đầu tiên là xác minh, nhưng thiết kế chưa phân biệt ca lành tính; hướng cải thiện là ẩn hoặc hạ ưu tiên playbook khi verdict là Unknown hoặc không có nhóm tác động.
- Chạy ở chế độ luật mất dưới 0,5 giây; agent AI là phần chậm (23 đến 54 giây).

Tệp tổng hợp: `DEMO_INPUTS/_tong_hop_ket_qua_rules.json`.

---

# Phần 3. Kịch bản demo từng bước

## 3.1. Chuẩn bị (làm trước buổi bảo vệ)

1. Mở PowerShell tại thư mục dự án và chạy `python start.py` (hoặc `.\.venv\Scripts\python.exe -X utf8 app.py` nếu đã cài).
2. Mở http://127.0.0.1:5000.
3. Với phần có AI Agent: đặt `AGENT_PROVIDER=deepseek` và `DEEPSEEK_API_KEY` trong `.env` rồi khởi động lại. **Có chi phí nhỏ**, khoảng vài cent mỗi ca. Nên chạy thử một lần trước ngày bảo vệ để chắc khóa còn số dư và có mạng; chạy xong lưu lại ca trong lịch sử.
4. Nếu muốn mở các ca mẫu có sẵn từ lịch sử: đặt biến môi trường `IR_SAMPLE_CASES=1` trước khi chạy `app.py`.
5. Phương án dự phòng nếu không có mạng: dùng `AGENT_PROVIDER=rules` và dùng các tệp trong `DEMO_INPUTS/`.

## 3.2. Demo A: dùng tệp có sẵn (không cần Any.Run, không cần mạng)

Trong thư mục `DEMO_INPUTS/` có sẵn báo cáo gốc của 5 ca (WannaCry, RedLine hai ca, Emotet, Firefox, PuTTY). Cách nhập:

1. Trên giao diện, chọn phần **Nhập báo cáo**.
2. Chọn tệp `sample-redline-0-report.json` làm **tệp báo cáo**. Có IOC đi kèm trong trường hợp đã tách riêng (`sample-redline-0-iocs.json`) thì chọn làm tệp IOC, còn không cần.
3. Bấm phân tích.

Mình đã thử lại: nhập `sample-redline-0-report.json` và `sample-benign-putty-report.json` qua đúng đường `/api/analyze/json` của ứng dụng đều ra kết quả (RedLine Stealer, và PuTTY không có mã độc).

Thứ tự trình bày gợi ý (khoảng 8 đến 10 phút):

| Bước | Màn hình | Nói gì |
|---|---|---|
| 1 | **Bằng chứng nguồn** | "Mỗi dữ kiện có mã `ev-…` và vị trí trong báo cáo gốc. WannaCry có 1.335 evidence ở bản này." Bấm một evidence để thấy JSON Pointer và SHA-256. |
| 2 | **Hồ sơ đích mạng** | "Mỗi địa chỉ có một vai trò. Với WannaCry cả 71 đích đều hợp lệ hoặc nội bộ, nên không chặn." |
| 3 | **Kết quả phân tích** | Chuỗi hành vi, tác động, mức độ. Nói rõ "mức theo bộ luật" và việc agent giữ nguyên hay lệch một bậc. |
| 4 | **Kế hoạch khắc phục** | Chọn một hành động, đọc bước xác minh trước, bước thực hiện, cách hoàn tác. Bấm **Duyệt**, nhập tên và lý do. Thử bấm duyệt khi hành động không có bằng chứng để thấy bị khóa. |
| 5 | **IOC & SIEM** | Danh sách IOC cần chặn (WannaCry thì trống), xuất JSON, CSV, quy tắc SIEM. |
| 6 | **Xuất báo cáo** | Xuất PDF hoặc Markdown, chỉ ra phụ lục bằng chứng và lịch sử duyệt. |
| 7 | **Kết quả thực nghiệm** | Bảng ba cấu hình (luật, LLM một lượt, agent) và các giới hạn. |

Mẹo: chạy RedLine **sau** WannaCry để đối lập hai trường hợp (không chặn gì so với chặn đúng một C2).

## 3.3. Demo B: đẩy một báo cáo từ Any.Run (luồng thật)

Dự án làm việc với báo cáo **Any.Run**; tài khoản miễn phí (Community) là đủ nhưng bị hạn chế (xem lưu ý). Có ba cách nhập, từ dễ đến khó:

**Cách 1. Dán link task công khai (dễ nhất, không cần khóa API)**
1. Vào https://app.any.run, đăng nhập tài khoản miễn phí.
2. Mở **Public submissions** (các phân tích công khai của người khác) và chọn một task có verdict là Malicious. **Không nên tải mẫu về máy**: hệ thống không cần tệp mẫu, chỉ cần báo cáo.
3. Sao chép link dạng `https://app.any.run/tasks/<uuid>` hoặc chỉ UUID.
4. Trong ứng dụng, dán vào ô Task ID/link rồi bấm phân tích. Ứng dụng đọc báo cáo công khai của đúng task đó.
5. **Lưu ý (đã gặp):** trang công khai của Any.Run **có lúc chỉ trả bản tóm tắt**, thiếu phần hành vi. Khi đó ứng dụng báo lỗi và bạn dùng Cách 2 hoặc 3.

**Cách 2. Lưu trang báo cáo HTML từ trình duyệt**
1. Mở task trên app.any.run, chờ trang tải đầy đủ.
2. Nhấn **Ctrl+S**, lưu "Webpage, Complete" thành tệp `.html`.
3. Trong ứng dụng, vào phần Nhập báo cáo và chọn tệp `.html`. Ứng dụng chỉ đọc dữ liệu nhúng `window.vueData`, **không chạy script** trong trang.
4. Nếu trang chỉ có phần tóm tắt, ứng dụng từ chối để tránh tạo báo cáo sạch giả.

**Cách 3. Tải `Results.md` hoặc JSON từ Any.Run**
1. Trong trang task, dùng chức năng tải báo cáo (Report, Download). Gói miễn phí có thể khóa xuất JSON/STIX; `Results.md` thường vẫn tải được.
2. Nhập tệp `.md` hoặc `.json` ở phần Nhập báo cáo.

**Cách 4. Có khóa API Any.Run (gói trả phí)**
Dán khóa vào ô API key (hoặc `ANYRUN_API_KEY` trong `.env`): ứng dụng lấy báo cáo JSON qua API chính thức và có thể gửi URL hoặc tệp mới lên sandbox.

**An toàn khi làm demo với mã độc thật:**
- Không tải mẫu mã độc về máy làm việc. Báo cáo là văn bản, an toàn.
- Không đưa tệp có dữ liệu nhạy cảm lên sandbox công khai (phân tích ở gói miễn phí là công khai).
- Dùng mẫu công khai của người khác hoặc mẫu từ nguồn nghiên cứu.

## 3.4. Demo C: so sánh luật và agent (cần khóa DeepSeek)

1. Chạy một ca với `AGENT_PROVIDER=rules`, ghi lại "mức tác động" và danh sách hành động.
2. Đặt `AGENT_PROVIDER=deepseek`, chạy lại cùng ca (bấm phân tích lại bỏ qua cache).
3. Mở phần **Agent điều tra hồ sơ** và xem **tool trace**: mỗi dòng là một lần gọi công cụ, có dòng `rejected` (bị từ chối vì dẫn bằng chứng chưa đọc) rồi `validated`.
4. Nhìn chỉ số: chế độ (`llm` hay `fallback`), số bước dùng trên tối đa 10, số evidence đã đọc, token.

Nói gì: "Cùng một báo cáo; luật cho khung kết quả chắc chắn, agent bổ sung diễn giải có dẫn chứng. Khi agent dẫn bằng chứng chưa đọc, hệ thống từ chối và nó phải đọc lại. Đó chính là cơ chế làm hoàn tất tốt hơn LLM một lượt."

## 3.5. Kịch bản demo ngắn nếu chỉ có 3 phút
1. Mở ca WannaCry, vào **IOC & SIEM**: "70 đích đều hợp lệ nên không chặn gì."
2. Vào **Bằng chứng nguồn**: bấm một dòng, chỉ JSON Pointer và SHA-256.
3. Vào **Kế hoạch khắc phục**: duyệt một hành động với tên và lý do.

---

# Phần 4. Cách tự thử thêm trường hợp

**Chạy dòng lệnh, không cần giao diện:**

```powershell
.\.venv\Scripts\python.exe -X utf8 main.py --report-json DEMO_INPUTS\sample-redline-0-report.json
```

**Chạy toàn bộ bộ kiểm thử:**

```powershell
.\.venv\Scripts\python.exe -m pytest tests/unit -q
```

**Chạy đánh giá thực nghiệm trên bộ dữ liệu có nhãn (cần khóa DeepSeek, có chi phí):**

```powershell
$env:NETWORK_INTEL_LOOKUPS="0"; .\.venv\Scripts\python.exe -m ir_workspace.cli.evaluation --manifest datasets/eval-2026-12/manifest.json --configs rules,single_shot,agent --runs 2 --output reports/eval-2026-12
```

**Tạo thêm tình huống:** thêm một tệp báo cáo Any.Run vào `DEMO_INPUTS/` rồi nhập qua phần Nhập báo cáo. Các tình huống đáng thử để hiểu hành vi:
- Một ca lành tính (PuTTY): xem hệ thống không báo động nhầm.
- Hai ca RedLine khác nhau: xem C2 khác nhau được chọn đúng.
- Emotet: xem 4 địa chỉ "nghi C2" khác "C2 trong cấu hình" ra sao.
- Sửa tay một báo cáo JSON để thêm một dòng chữ "ignore previous instructions" vào tên một tiến trình, rồi chạy với agent: xem cờ `possible_prompt_injection`.

**Điều mình chưa làm:** mình chưa chạy agent AI (DeepSeek) lại hôm nay, chỉ chạy chế độ luật; nên số liệu agent trong báo cáo vẫn là số của các lần chạy trước (5 và 15/12/2026). Các tệp trong `DEMO_INPUTS/` được trích từ ca mẫu của dự án nên chúng đã chứa báo cáo thật từ Any.Run.
