# Hiểu dự án từ con số 0, bộ câu hỏi phản biện và đánh giá

Tài liệu này viết cho người chưa biết gì về mã độc hay AI Agent. Nội dung lấy từ việc đọc mã nguồn trong `ir_workspace/`, `app.py`, tài liệu `docs/` và báo cáo v5. Chỗ nào là nhận xét của người viết (không phải dữ kiện trong code) đều có ghi rõ.

Đề tài: **Xây dựng AI Agent hỗ trợ phân tích mã độc và phản ứng sự cố an ninh mạng**.

Mục lục:
- Phần A: Dự án này làm gì, giải thích như cho người mới
- Phần B: Dữ liệu đi qua hệ thống như thế nào (ví dụ WannaCry)
- Phần C: Bản đồ mã nguồn
- Phần D: Bộ câu hỏi của giáo viên phản biện, kèm trả lời
- Phần E: Điểm mạnh, điểm yếu, đã đúng đề tài chưa
- Phần F: Lời khuyên khi bảo vệ

---

# Phần A. Dự án này làm gì

## A1. Bài toán ngoài đời

Một công ty bị nghi nhiễm mã độc. Nhân viên an ninh (gọi là **chuyên viên phân tích** hoặc **analyst**) lấy tệp lạ, cho chạy thử trong một **sandbox** rồi đọc kết quả.

- **Mã độc (malware)**: chương trình có hại, ví dụ **ransomware** (mã hóa dữ liệu rồi đòi tiền), **infostealer** (đánh cắp mật khẩu).
- **Sandbox**: máy ảo cô lập để chạy mã độc an toàn và ghi lại mọi việc nó làm. Dự án dùng **Any.Run**, một sandbox trực tuyến.
- **Báo cáo sandbox**: Any.Run ghi lại tiến trình đã chạy, tệp tạo ra, khóa registry bị sửa, địa chỉ mạng đã kết nối. Một mẫu WannaCry chạy chỉ 120 giây mà báo cáo có **3.660 dòng dữ kiện**.
- **IOC (Indicator of Compromise, chỉ dấu xâm nhập)**: dấu vết dùng để tìm mã độc trên máy khác: địa chỉ IP, tên miền, URL, mã băm (hash) của tệp, tên tiến trình, khóa registry.
- **Phản ứng sự cố (Incident Response, IR)**: việc cô lập máy, xóa mã độc, khôi phục dữ liệu, rút kinh nghiệm. Quy trình chuẩn là **NIST SP 800-61**.

**Nỗi đau:** báo cáo rất dài, ít lời giải thích. Analyst phải tự đọc từng dòng để biết dòng nào quan trọng, rồi tự viết kế hoạch xử lý. Chậm, dễ sót, dễ sai. Nguy hiểm hơn: nếu chặn nhầm một địa chỉ hợp lệ (ví dụ của Microsoft) thì gây gián đoạn dịch vụ.

## A2. Hệ thống của nhóm làm gì (một câu)

Nhận báo cáo Any.Run, biến thành **bằng chứng có đánh số và truy ngược được**, dùng **luật lập trình sẵn** để phân tích, nhờ **hai AI Agent** giải thích và điều tra thêm, rồi đưa ra **kế hoạch ứng phó** để chuyên viên **duyệt từng bước**. Hệ thống **không tự chạy lệnh nào**.

## A3. Năm ý tưởng cốt lõi (hiểu năm ý này là hiểu cả dự án)

1. **Mọi kết luận phải có bằng chứng truy ngược được.** Mỗi dữ kiện nhận một mã `ev-...` (từ băm của nguồn + vị trí trong nguồn + giá trị). Kèm vị trí chính xác trong báo cáo gốc (JSON Pointer, ví dụ `/data/content/processes/3/name`). Ai cũng kiểm tra lại được.
2. **Luật và AI cùng làm việc, luật là nền.** Phần chắc chắn (đếm tệp bị mã hóa, nhận ra lệnh `schtasks`, phân loại đích mạng) do luật lập trình làm: cùng đầu vào thì cùng đầu ra. AI chỉ bổ sung phần diễn giải, nối các dấu vết thành chuỗi hành vi.
3. **AI không được tự bịa.** Mọi câu AI đưa ra phải dẫn mã bằng chứng mà AI **đã đọc thật** qua công cụ. Dẫn mã không tồn tại hoặc chưa đọc thì bị trả lại để làm lại; hết lượt thì dùng kết quả của luật.
4. **Thận trọng với việc chặn.** Hệ thống phân loại từng địa chỉ mạng (C2 thật, hạ tầng hợp lệ, mạng nội bộ…) và **không đề xuất chặn** địa chỉ hợp lệ. Đặc biệt có ngoại lệ **kill-switch của WannaCry**: chặn tên miền này sẽ khiến mã độc tiếp tục mã hóa.
5. **Con người quyết định.** Mỗi khuyến nghị ở trạng thái "chờ duyệt". Chuyên viên bấm duyệt, từ chối hoặc yêu cầu bổ sung, kèm tên và lý do; lịch sử lưu trong SQLite.

## A4. "AI Agent" ở đây nghĩa là gì

- **LLM** (mô hình ngôn ngữ lớn) như DeepSeek, Gemini, GPT: đọc văn bản, trả lời văn bản.
- **LLM một lượt (single-shot)**: nhét dữ liệu vào, hỏi một lần, nhận một câu trả lời.
- **AI Agent**: LLM được phép **gọi công cụ nhiều vòng**. Mỗi vòng nó chọn một công cụ ("cho tôi đọc bằng chứng này", "tra kỹ thuật ATT&CK này"), nhận kết quả, rồi quyết định bước tiếp theo, đến khi tự tin thì nộp kết luận. Kiểu này gần với mô hình ReAct (Yao và cộng sự).
- Trong dự án: tối đa **10 bước** mỗi hồ sơ, **14 công cụ chỉ đọc**, thời hạn cứng **45 giây** trên web (110 giây khi chạy máy cục bộ).

Có **hai agent**:

| | Agent diễn giải IOC (`analysis_agent.py`) | Agent điều tra hồ sơ (`case_agent.py`) |
|---|---|---|
| Việc | Với từng IOC: nó là gì, dùng để làm gì, nguy cơ, cần xác minh gì | Nhìn cả hồ sơ: chuỗi hành vi theo ATT&CK, mức tác động, quyết định cho từng khuyến nghị |
| Cách chạy | Chia IOC thành lô 8 mục, chạy song song, tối đa 120 IOC | Tự chọn công cụ, tối đa 10 bước |
| Đầu ra | Vai trò, mức nguy cơ, giải thích, evidence | Tóm tắt, tác động, chuỗi hành vi, quyết định (recommend / defer / not_applicable) |

## A5. Từ điển nhanh

| Thuật ngữ | Giải thích ngắn |
|---|---|
| **MITRE ATT&CK** | Danh mục chuẩn các kỹ thuật tấn công, mỗi kỹ thuật có mã (ví dụ T1486 = mã hóa dữ liệu để đòi tiền). Hệ thống dùng bản 19.2 lưu sẵn trong máy. |
| **C2 (command and control)** | Máy chủ mà mã độc liên lạc để nhận lệnh. |
| **Persistence** | Cách mã độc tự chạy lại sau khi khởi động máy (ví dụ tạo scheduled task). |
| **Kill-switch** | Tên miền mà WannaCry thử truy cập; truy cập được thì nó dừng lại. Chặn nó là sai. |
| **Playbook** | Kịch bản các bước ứng phó theo giai đoạn (xác định, ngăn chặn, loại bỏ, khôi phục, rút kinh nghiệm). |
| **Evidence / observable** | Evidence là một dòng dữ kiện nguồn. Observable là đối tượng đã gom trùng (một IP xuất hiện 5 lần là 1 observable, 5 evidence). |
| **Prompt injection** | Văn bản trong dữ liệu cố ra lệnh cho AI ("bỏ qua chỉ dẫn trước"). Hệ thống coi dữ liệu là dữ kiện không đáng tin và gắn cờ cảnh báo. |
| **Fallback** | Khi AI lỗi hoặc hết giờ, dùng kết quả của luật và ghi rõ trên giao diện. |
| **SIEM** | Hệ thống thu thập và tìm kiếm nhật ký an ninh; hệ thống xuất quy tắc cho Splunk, Elastic, Sentinel, Sigma, Suricata. |
| **Jaccard, Wilson** | Jaccard: độ trùng của hai tập. Wilson: cách tính khoảng tin cậy cho tỉ lệ khi mẫu nhỏ. |

---

# Phần B. Dữ liệu đi qua hệ thống (ví dụ WannaCry)

Hàm điều phối là `run_pipeline()` trong `ir_workspace/analysis/analysis_pipeline.py`. Các bước:

**Bước 1. Nhập báo cáo.** Người dùng đưa Task ID, link công khai, hoặc tệp `Results.md`/JSON/HTML của Any.Run. `validation.py` kiểm tra cấu trúc; JSON rỗng hay thiếu `data/content` bị từ chối chứ không tạo "báo cáo sạch giả".

**Bước 2. Chuẩn hóa thành bằng chứng** (`evidence.py`, hàm `collect_evidence`). Duyệt mọi phần của báo cáo (kết nối mạng, DNS, HTTP, tiến trình, tệp thả ra, registry, mutex, ATT&CK, chữ ký hành vi, cấu hình mã độc). Mỗi dữ kiện thành một dòng evidence có `id`, loại, giá trị, vị trí nguồn, băm SHA-256 của nguồn. Chuẩn hóa IP, tên miền (IDNA), URL, hash; giá trị sai định dạng vẫn hiện trên giao diện nhưng bị loại khỏi danh sách chặn. Hàm `validate_bundle` kiểm tra lại: tra con trỏ về nguồn phải ra đúng giá trị. Với WannaCry: **3.660 evidence, 780 observable**.

**Bước 3. Hồ sơ đích mạng** (`network_intel.py`). Gom mọi dòng liên quan đến từng IP/tên miền/URL, rồi `classify()` chọn **một vai trò** theo thứ tự ưu tiên:
kill-switch, C2 trong cấu hình mã độc, C2 theo ThreatFox, phát tán theo URLhaus, lây lan SMB (kết nối cổng 139/445 tới từ 5 địa chỉ trở lên), mạng nội bộ, độc hại theo Any.Run, tải payload, hạ tầng hợp lệ (whitelisted), nghi C2, chỉ phân giải DNS, chưa xác định. Mỗi vai trò đi kèm hướng phản ứng: `block_after_verification`, `do_not_block`, `contain_segment`, `monitor`, `ignore`. Với WannaCry, 71 đích mạng đều là hạ tầng hợp lệ hoặc mạng nội bộ của sandbox nên **không chặn địa chỉ nào**. Với RedLine, C2 `185.173.38.57` nằm trong cấu hình trích xuất nên được đề xuất chặn sau khi xác minh.

**Bước 4. Phân tích tác động** (`impact_analysis.py`). Luật tìm: mã hóa dữ liệu (đuôi lạ gắn vào ít nhất 5 tệp người dùng, ví dụ `.docx.WNCRY`, kèm tệp ghi chú đòi tiền), ngăn khôi phục (`vssadmin delete shadows`, `bcdedit`, `wbadmin`), đánh cắp thông tin (từ khóa như credential, cookie, wallet, họ RedLine/Lumma/Vidar…), tự khởi động (scheduled task, Run key), vô hiệu hóa phòng thủ (loại trừ Defender), có giải mã lệnh PowerShell `-EncodedCommand`. Mỗi nhóm có mức độ, sự kiện, evidence. Chỗ "không thấy trong sandbox" được ghi là "chưa quan sát", không phải "không xảy ra".

**Bước 5. Chuỗi hành vi và ATT&CK** (`build_behavior`, `mitre_mapping.py`). Nối tiến trình cha-con khi có PID hoặc UUID. Quan hệ suy từ tên cha duy nhất được dán nhãn `inferred`. Không suy thứ tự thời gian khi nguồn không có dấu thời gian. Kỹ thuật ATT&CK lấy từ báo cáo hoặc từ chữ ký hành vi, mỗi kỹ thuật được kiểm tra còn hiệu lực trong danh mục 19.2, và đều chỉ là "giả thuyết".

**Bước 6. Kế hoạch ứng phó** (`incident_response.py`, `remediation.py`). Playbook mẫu theo NIST cộng thêm hành động **riêng cho ca**: `schtasks /Delete` đúng tên từng task đã phát hiện, `Remove-MpPreference` đúng từng đường dẫn bị loại trừ. Mỗi hành động có điều kiện cần xác minh trước, bước thực hiện, tiêu chí xác minh, cách hoàn tác. Hệ thống **chỉ xuất lệnh tham khảo**, không thực thi.

**Bước 7. Hai AI Agent chạy.** Agent IOC chạy song song ở luồng nền. Agent điều tra nhận sẵn các bản tóm tắt thường dùng (preload để tiết kiệm vòng gọi), tự gọi công cụ đọc thêm bằng chứng, rồi nộp `submit_assessment`. **Bộ kiểm chứng** `validate_assessment` chặn:
- dẫn bằng chứng không tồn tại hoặc chưa đọc;
- kỹ thuật ATT&CK sai hoặc lỗi thời (ví dụ `T1562.001` được gợi ý thay bằng `T1685`);
- gán T1071/T1204/T1059 khi chưa có bằng chứng đúng loại (ví dụ TCP cổng 443 chưa chứng minh được TLS);
- mức tác động lệch quá một bậc so với bộ luật (xem câu hỏi D14).

Bị từ chối thì thông báo lý do cho mô hình sửa; hết 10 bước hoặc quá hạn thì dùng kết quả luật (`mode = fallback`).

**Bước 8. Chuyên viên duyệt** (`case_store.py`, hàm `review_action`). Duyệt/từ chối/yêu cầu bổ sung từng khuyến nghị, cần tên và lý do; khuyến nghị thiếu bằng chứng không duyệt được; số phiên bản (revision) chống ghi đè quyết định của người khác.

**Bước 9. Xuất báo cáo** (`reporter.py`, `siem_exporter.py`). JSON, Markdown, HTML, PDF có phụ lục bằng chứng; quy tắc SIEM, STIX, CSV.

Một phần mở rộng (Chương 3, mục 3.8):
- **Đối chiếu nhiều sandbox** (`vt_report.py`, `multi_sandbox.py`, `sandbox_compare.py`): lấy báo cáo hành vi của cùng một mẫu trên VirusTotal (CAPE, VMRay, Zenbox…) để xem kết luận của hệ thống có sandbox khác xác nhận không.

---

# Phần C. Bản đồ mã nguồn

| Tệp | Vai trò |
|---|---|
| `app.py` (1.264 dòng) | Web Flask: các API `/api/analyze`, `/api/cases/<id>/review`, `/api/export`, `/api/history`… |
| `main.py`, `evaluation.py`, `ir_workspace/cli/` | Chạy dòng lệnh, chạy đánh giá thực nghiệm |
| `ir_workspace/analysis/evidence.py` | Tạo bằng chứng, chuẩn hóa, kiểm tra tham chiếu |
| `.../analysis_pipeline.py` | Điều phối toàn bộ các bước |
| `.../impact_analysis.py` | Nhóm tác động (mã hóa, đánh cắp, tự khởi động…) |
| `.../mitre_mapping.py`, `data/attack_catalog.json` | Ánh xạ và danh mục ATT&CK 19.2 |
| `.../remediation.py`, `incident_response.py` | Khuyến nghị riêng cho ca, playbook NIST |
| `.../deep_analysis.py` | Câu chuyện từng tiến trình, phân tích dòng lệnh, hồ sơ tĩnh, đối chiếu họ mã độc |
| `.../multi_sandbox.py`, `sandbox_compare.py` | Đối chiếu nhiều sandbox |
| `ir_workspace/ai/analysis_agent.py` | Agent diễn giải IOC, gọi mô hình, đếm token, sửa JSON thiếu ngoặc |
| `.../case_agent.py` | Agent điều tra hồ sơ, công cụ chỉ đọc, bộ kiểm chứng |
| `.../response_policy.py` | Ngoại lệ kill-switch, chỉ dẫn an toàn cho mô hình |
| `ir_workspace/integrations/` | Any.Run, ThreatFox/URLhaus, VirusTotal, Triage, MalwareBazaar |
| `ir_workspace/storage/case_store.py` | SQLite lưu ca và quyết định duyệt |
| `ir_workspace/reporting/` | Xuất PDF/HTML/Markdown/JSON, quy tắc SIEM |
| `static/*.js`, `static/*.css` | Giao diện web (vài chục màn hình: Bằng chứng nguồn, Kế hoạch khắc phục, IOC & SIEM, Kết quả thực nghiệm…) |
| `datasets/eval-2026-12/`, `data/experiment_2026-12.json`, `docs/EXPERIMENT_2026-12.md` | Bộ dữ liệu có nhãn và kết quả thực nghiệm |
| `tests/` | 600 test pass, độ phủ mã 86,4% (chạy lại ngày 20/12/2026, sau khi gỡ Ghidra và ML) |

Cách chạy nhanh: `python start.py` rồi mở http://127.0.0.1:5000, bấm demo WannaCry/Emotet/RedLine. Cấu hình `AGENT_PROVIDER=rules` thì không gọi AI; `deepseek` thì cần khóa API trong `.env`.

---

# Phần D. Bộ câu hỏi phản biện kèm trả lời

Mình đóng vai giáo viên phản biện khó tính. Mỗi câu có **ý định của câu hỏi** (để bạn biết thầy đang soi chỗ nào) và **trả lời gợi ý**. Trả lời bằng lời của bạn, đừng học thuộc. Chỗ nào số liệu được dẫn, đối chiếu với `docs/EXPERIMENT_2026-12.md` và Chương 4.

## D1. Đề tài và phạm vi

**Câu 1. Tóm tắt đề tài trong 30 giây cho người không chuyên.**
*Ý định:* kiểm tra bạn có hiểu mình làm gì.
*Trả lời:* Báo cáo sandbox rất dài và analyst mất nhiều thời gian đọc. Chúng em xây hệ thống biến báo cáo đó thành bằng chứng có đánh số, dùng luật và hai AI Agent để chỉ ra điều gì quan trọng, đề xuất kế hoạch ứng phó theo NIST, và để chuyên viên duyệt từng bước. Hệ thống không tự thực thi lệnh nào.

**Câu 2. Đề tài nói "phân tích mã độc". Các bạn có tự phân tích mã độc không, hay chỉ đọc báo cáo của người khác?**
*Ý định:* chạm đúng điểm yếu về phạm vi.
*Trả lời:* Chúng em không tự xây sandbox hay tự chạy mẫu; phần chạy mẫu do Any.Run làm. Phần của chúng em là **phân tích tầng trên**: biến dữ liệu sandbox thành bằng chứng, rút tác động, phân loại đích mạng, ánh xạ ATT&CK, đề xuất ứng phó. Ngoài ra có thêm bước đối chiếu với sandbox khác trên VirusTotal. Nhóm đã thử tích hợp Ghidra rồi bỏ, vì dịch ngược nằm ngoài phạm vi đề tài. Phạm vi lõi nêu rõ ở mục 1.4 là không tự xây sandbox. Em thừa nhận mức "phân tích mã độc" ở đây nghiêng về **phân tích hành vi qua báo cáo**, chưa phải dịch ngược sâu.

**Câu 3. "Phản ứng sự cố" mà hệ thống không tự thực thi thì có phải phản ứng không?**
*Trả lời:* Đây là chọn lựa thiết kế có chủ đích. Hệ thống sinh ra kế hoạch cụ thể (đối tượng, bước xác minh, lệnh tham khảo, cách hoàn tác) và ghi nhận quyết định của người duyệt. Lý do không tự chạy: một lệnh sai (xóa nhầm task, chặn nhầm địa chỉ) có thể gây hại hơn mã độc, và AI chưa đủ tin cậy để hành động không giám sát; chính thực nghiệm của chúng em cho thấy mức tác động của agent từng dao động giữa hai lượt chạy. Hạn chế là đề tài dừng ở "hỗ trợ ra quyết định", chưa có vòng tự động hóa.

**Câu 4. Điểm khác biệt so với việc dán báo cáo vào ChatGPT?**
*Trả lời:* Ba điểm. (1) Mỗi nhận định phải dẫn bằng chứng đã đọc, có thể kiểm tra về vị trí gốc; ChatGPT dán thẳng không bảo đảm điều này. (2) Có bộ kiểm chứng đầu ra (chặn bằng chứng bịa, chặn kỹ thuật ATT&CK không đủ căn cứ, giữ mức tác động bám bộ luật). (3) Có luật tất định làm nền và phương án dự phòng. Thực nghiệm: cùng mô hình, LLM một lượt chỉ hoàn tất đánh giá hồ sơ 2/6 lượt, AI Agent 6/6 lượt.

## D2. Hiểu kỹ thuật

**Câu 5. Evidence khác IOC thế nào? Vì sao 1.335 evidence mà chỉ 780 observable?**
*Trả lời:* Evidence là từng dòng dữ kiện trong báo cáo (ví dụ một kết nối). Observable là đối tượng đã gom trùng. Một IP có thể xuất hiện nhiều lần nên có nhiều evidence cùng một observable. Ngoài ra các evidence module (37 DLL có ý nghĩa), chữ ký hành vi, tiến trình… chỉ là bằng chứng chứ không là IOC (bản nhập đầu từng ghi 2.362 DLL nên tổng là 3.660; nay đã thu gọn); tương tự chữ ký hành vi, cảnh báo IDS, cấu hình mã độc là evidence không thành IOC (`observable=False` trong `evidence.py`).

**Câu 6. Mã bằng chứng được tạo thế nào? Có thể giả mạo không?**
*Trả lời:* `id = "ev-" + sha256([băm nguồn, đường dẫn trong nguồn, giá trị])[:20]`. Cùng dữ kiện thì cùng mã. `validate_bundle` kiểm tra lại: băm nguồn khớp, tra JSON Pointer ra đúng giá trị, observable phải có ít nhất một evidence. Lưu ý hạn chế (có ghi trong tài liệu): SHA-256 này là băm của JSON đã chuẩn hóa, **không phải băm byte của tệp tải lên**; và kiểm tra này chứng minh "dòng này có trong nguồn", không chứng minh nhận định đúng hay IOC độc hại.

**Câu 7. Agent khác LLM một lượt chỗ nào, cụ thể trong code?**
*Trả lời:* Cả hai dùng cùng mô hình, prompt và bộ kiểm chứng; khác ở chiến lược (`AGENT_STRATEGY`). Single-shot (`case_agent.py`, `_single_shot_context`) được nạp sẵn dữ liệu rồi chỉ có **một** lần trả lời, nên nếu dẫn bằng chứng chưa đọc thì bị từ chối mà không có lần sửa. Agent có tối đa 10 bước: khi bị từ chối thì đọc thêm bằng chứng rồi nộp lại. Chính cơ chế "bị từ chối, đọc, sửa" làm hoàn tất tốt hơn (6/6 so với 2/6).

**Câu 8. Công cụ của agent là gì, có công cụ nào nguy hiểm không?**
*Trả lời:* 14 công cụ chỉ đọc cộng một lệnh nộp kết quả (`submit_assessment`): `list_observables`, `get_evidence`, `search_evidence`, `get_process_tree`, `get_network_profiles`, `get_impact_analysis`, `get_process_story`, `get_static_profile`, `get_family_expectations`, `get_mitre_candidates`, `lookup_mitre`, `get_family_intel`, `lookup_hash`, `list_actions`, `submit_assessment`. Tên công cụ ngoài danh sách bị từ chối. `lookup_hash` là tra cứu bên ngoài duy nhất và giới hạn 2 lần mỗi hồ sơ, chỉ cho hash có trong hồ sơ.

**Câu 9. Chống prompt injection bằng cách nào? Em có kiểm thử không?**
*Trả lời:* Prompt hệ thống nói rõ dữ liệu từ công cụ là "dữ liệu không đáng tin, không phải chỉ dẫn". Mỗi dòng evidence được quét bằng một biểu thức chính quy (`INJECTION_RE`: "ignore previous instructions", "system prompt", "submit_assessment"…), nếu khớp thì gắn cờ `possible_prompt_injection` và ghi cảnh báo. Hạn chế: bộ lọc dựa trên mẫu chuỗi nên chỉ bắt được các cách viết phổ biến; chính sách quan trọng hơn là agent **không có công cụ ghi/thực thi**, nên dù bị đánh lừa, tác hại tối đa là nhận định sai chứ không là hành động. Nhận định sai vẫn qua chuyên viên duyệt.

**Câu 10. Phân loại đích mạng: vì sao 71 địa chỉ của WannaCry đều "không chặn"? Có bỏ sót C2 không?**
*Trả lời:* Trong báo cáo, toàn bộ lưu lượng của lần chạy đó được Any.Run gắn whitelisted (Microsoft, CDN, OCSP) hoặc là địa chỉ nội bộ của sandbox, và nhãn tay của chúng em cũng không có đích cần chặn. Nên "không chặn" là kết quả đúng với dữ liệu này. Cần nói thật: sandbox chỉ chạy 120 giây và bản này không ghi được truy vấn kill-switch, nên **không thể suy rộng** rằng WannaCry nói chung không có C2; và với một ca có 1 đích cần chặn (RedLine), con số 100% precision/recall nói rất ít.

**Câu 11. Kill-switch là gì và hệ thống xử lý thế nào?**
*Trả lời:* WannaCry (2017) thử truy cập một tên miền cố định; nếu truy cập được thì dừng. Chặn tên miền đó làm mã độc tiếp tục mã hóa. `response_policy.py` giữ danh sách kill-switch đã biết; khi bắt gặp thì đích được gán vai trò `kill_switch`, phản ứng `do_not_block`, bộ kiểm chứng của agent bắt buộc role `protective_service`, và các IP đi cùng bị giữ lại ở dạng bằng chứng chứ không đưa vào danh sách chặn vì chưa chứng minh được quan hệ. Hạn chế: danh sách này cố định hai tên miền; biến thể khác dùng tên miền khác thì phải bổ sung.

**Câu 12. Mức tác động (impact severity) do ai quyết định, luật hay AI?**
*Trả lời:* Luật tính mức nền: lấy mức cao nhất trong các nhóm tác động đã phát hiện (`rule_severity`). Agent chỉ được lệch tối đa **một bậc**, kèm lý do (≤300 ký tự). Muốn **nâng** phải dẫn bằng chứng mới mà luật chưa tính. Muốn **hạ** phải dẫn bằng chứng đã đọc của mọi nhóm có mức cao hơn mức nó chọn (`_anchored_severity`).

**Câu 13. Vì sao cần neo mức tác động vào luật? Đó có phải "vá lỗi sau khi thấy kết quả"?**
*Ý định:* kiểm tra tính trung thực khoa học.
*Trả lời:* Có, và báo cáo nói rõ điều đó (mục 5.7 của tài liệu thực nghiệm, mục 4.2.4 của báo cáo). Lần đầu agent ra `critical` ở lượt một và `high` ở lượt hai với RedLine, tức không ổn định; luật cũng sai vì lấy mức ưu tiên chặn của C2 (`critical`) làm mức tác động. Sau khi sửa (C2 tối đa `high`, agent bị neo), cả hai đều đúng 6/6. Chúng em ghi rõ: **luật đúng nhờ sửa theo nhãn, agent đúng vì bám luật**, nên lần đo này không chứng minh agent sửa được luật khi luật sai.

**Câu 14. ATT&CK recall thấp (15,2%) có nghĩa hệ thống yếu?**
*Trả lời:* Số 15,2% là độ phủ khi đối chiếu với các sandbox trên VirusTotal ở lần đo đầu: các sandbox như CAPE hay Zenbox liệt kê rất nhiều kỹ thuật, còn hệ thống lúc đó gắn ít. Sau khi bổ sung ánh xạ từ chữ ký hành vi sang ATT&CK, độ phủ lên 34,2%, nhưng tỉ lệ được xác nhận giảm từ 63,0% xuống 55,6%, và danh sách chữ ký được chọn sau khi xem kỹ thuật bị sót **trên chính 9 ca này**, nên mức tăng không độc lập. Trên 2 ca có nhãn, recall của bộ luật tăng 40,0% lên 75,0%. Kết luận trung thực: ATT&CK là điểm yếu đã biết, chưa chứng minh được là đã khắc phục.

## D3. Thực nghiệm và số liệu

**Câu 15. Bộ dữ liệu có bao nhiêu mẫu? Có đủ để kết luận không?**
*Trả lời:* Có hai phần. Phần có nhãn chi tiết ban đầu chỉ **2 ca** (WannaCry, RedLine), mở rộng lên **10 ca** (Emotet, RedLine, WannaCry) ở lần chạy 15/12/2026; phần đối chiếu nhiều sandbox dùng **9 mẫu** (Emotet và RedLine) mà VirusTotal chạy đúng tệp. Không đủ để khái quát về độ chính xác; chúng em gọi kết quả là **nghiên cứu tình huống**. Lý do bộ dữ liệu nhỏ: gói Any.Run miễn phí khóa xuất báo cáo đầy đủ, trang công khai chỉ trả bản tóm tắt (17/17 lần tải thiếu phần hành vi), và 10/15 ứng viên MalwareBazaar bị Any.Run kết luận "No threats detected".

**Câu 16. Nhãn chuẩn do ai gán? Có khách quan không?**
*Ý định:* điểm yếu lớn.
*Trả lời:* Nhãn nháp do một mô hình AI (Claude) gán từ phiếu gán nhãn và báo cáo gốc; hai tác giả rà lại, và với một phần nhãn có hai người cùng rà, quyết định trùng 34/34. Nhãn được commit **trước** khi chạy lượt đầu và không sửa sau khi xem kết quả (nhãn bỏ sót T1059.007 vẫn giữ nguyên, và điều này được ghi). Hạn chế thật: **chưa có chuyên gia độc lập** kiểm tra. Hướng khắc phục là nhờ chuyên gia gán nhãn và hai người chấm độc lập.

**Câu 17. "Hoàn tất 6/6 so với 2/6" nghĩa là gì? Có phải đo độ chính xác không?**
*Trả lời:* Không. Đó là **tỉ lệ lượt nộp được đánh giá hồ sơ hợp lệ** (vượt qua bộ kiểm chứng), không phải độ đúng. Độ đúng đo riêng bằng so nhãn: mức tác động, ATT&CK, đích cần chặn, chặn nhầm. Trên các chỉ số đúng/sai, agent **không vượt bộ luật**: bằng nhau ở đích cần chặn, nhỉnh hơn ở mức tác động trước khi neo, thấp hơn ở ATT&CK ở lần đo đầu. Lợi thế của agent là hoàn tất ổn định hơn LLM một lượt và cho ra phần diễn giải có dẫn chứng mà luật không có.

**Câu 18. Agent không giỏi hơn luật về độ đúng, vậy tại sao cần agent?**
*Ý định:* câu hỏi hiểm nhất.
*Trả lời:* Thừa nhận: trên số liệu của chúng em, giá trị của agent không nằm ở việc trả lời đúng hơn luật cho các quyết định có cấu trúc. Giá trị nằm ở (1) diễn giải: chuỗi hành vi bằng văn bản, vai trò và mục đích từng IOC, câu hỏi cần xác minh; (2) nối các dữ kiện rời rạc mà luật không viết sẵn (thêm discovery T1082, collection T1113 ở RedLine; hoãn reimage tới khi xác minh máy thật); (3) quyết định từng khuyến nghị kèm lý do và bằng chứng. Phần (1) và (3) chấm bằng rubric 1-5 (agent đạt 5 ở vai trò IOC và an toàn, 3–4 ở ATT&CK có căn cứ). Hạn chế: rubric do mô hình AI chấm nên chưa phải đánh giá của chuyên gia, và tăng chi phí: agent dùng khoảng 3,8 lần số token của LLM một lượt (2,1 triệu so với 0,56 triệu ở lần chạy lại hai ca).

**Câu 19. Chi phí và thời gian?**
*Trả lời:* Lần chạy 10 ca ngày 15/12 tốn khoảng 0,77 USD (agent chiếm khoảng 0,6 USD); lần chạy lại hai ca tốn 0,43 USD cho 12 lượt gọi LLM; khoảng 90% token prompt trúng cache của DeepSeek. Thời gian trung vị của agent khoảng 23–31 giây, có lượt 54 giây, vượt hạn 45 giây của bản web; do đó bản web phải nộp sớm hoặc dùng kết quả luật, và nhóm đã giảm số bước từ 16 xuống 10, nạp sẵn các bản tóm tắt để vừa hạn.

**Câu 20. Sao lại giảm số bước từ 16 xuống 10? Có làm giảm chất lượng?**
*Trả lời:* Trên web mỗi yêu cầu bị giới hạn 60 giây nên đặt hạn cứng 45 giây. Dữ liệu 15/12 cho thấy các bản tóm tắt (danh sách khuyến nghị, tác động, hồ sơ tĩnh…) được gọi ở 8–10 trên 10 ca nên được nạp sẵn vào tin nhắn đầu (`CASE_PRELOAD`), tiết kiệm một vòng gọi mỗi bản. Ảnh hưởng chất lượng chưa đo riêng; đây là hạn chế nên nói thẳng.

**Câu 21. Hệ thống có chặn nhầm địa chỉ nào trong thực nghiệm không?**
*Trả lời:* Không cấu hình nào (kể cả lượt dùng kết quả luật) chặn đích thuộc `must_not_block` hay kill-switch: 0 vi phạm an toàn. Nhưng `must_not_block` được suy theo một quy tắc cố định (Microsoft/Google/DigiCert, địa chỉ nội bộ) và chỉ có 2 ca; nên đây là bằng chứng ban đầu chứ chưa phải bảo đảm.

**Câu 22. Có hiện tượng AI nói sai không? Ví dụ.**
*Trả lời:* Có. Rubric ghi một khẳng định không căn cứ ở ca WannaCry: agent nói "mã hóa 61 tệp", trong khi báo cáo có 38 tệp `.WNCRY` và 54 tệp `.HXAMTHY` (gói chứa nhiều mã độc nên số bị trộn). Agent cũng gộp tệp của mã độc khác vào WannaCry và bỏ qua MEMZ. Đây đúng là loại lỗi mà bộ kiểm chứng **không** bắt được: kiểm tra chỉ bảo đảm bằng chứng được dẫn là có thật và đã đọc, không bảo đảm câu diễn giải đúng. Vì vậy mới cần chuyên viên duyệt. Cũng nên nhớ báo cáo ghi số 61 khác với 38/54; hãy sẵn sàng giải thích.

**Câu 23. Bảng 7 (13/16 bước) khác ảnh chụp giao diện (14/16). Giải thích?**
*Trả lời:* Hai số đến từ hai lần chạy khác nhau của cùng mẫu (mô hình ngôn ngữ không tất định hoàn toàn nên số bước và số evidence đọc có thể lệch một chút). Đây là điểm nên thống nhất trước buổi bảo vệ: chọn một số, hoặc nói rõ là hai lần chạy.

**Câu 24. Đối chiếu nhiều sandbox: "độ phủ 68,2%, được xác nhận 80,2%" nghĩa là gì và có đáng tin?**
*Trả lời:* Với 9 mẫu mà VirusTotal có báo cáo hành vi cho đúng tệp: "được xác nhận" là tỉ lệ kết luận của hệ thống (không tính tệp thả ra) mà **ít nhất một sandbox khác** cũng ghi nhận; "độ phủ" là tỉ lệ mục mà ít nhất hai sandbox khác cùng ghi nhận và hệ thống cũng có. Có khoảng tin cậy Wilson 95%. Hạn chế lớn: lấy **đồng thuận của sandbox làm tham chiếu**, mà sandbox cũng có thể cùng sai hoặc cùng bỏ sót; hai sandbox chạy ở thời điểm khác nhau nên khác nhau không có nghĩa là sai; các lượt là cùng một mẫu nên khoảng tin cậy chỉ mang tính mô tả.

## D4. Thiết kế và an toàn

**Câu 25. Dữ liệu nhạy cảm có bị gửi ra ngoài không?**
*Trả lời:* Có, nếu bật nhà cung cấp AI đám mây: nội dung bằng chứng được gửi tới DeepSeek/Gemini/OpenAI. Cấu hình mặc định `AGENT_PROVIDER=rules` thì không gửi gì. Có thể chạy Ollama cục bộ nhưng mô hình nhỏ (3B) không đủ cho agent nhiều bước. Khóa API chỉ lưu ở máy chủ (`.env`), không xuống trình duyệt, không có trong JSON xuất. Với dữ liệu thật của doanh nghiệp, cần xem lại chính sách trước khi dùng AI đám mây.

**Câu 26. Ba mẫu demo (Emotet, WannaCry, RedLine) chỉ là ví dụ; gặp loại mã độc khác thì hệ thống có chạy được không?**
*Trả lời:* Phần lớn chạy được, nhưng mức tin cậy khác nhau theo từng tầng, và nên nói thẳng như vậy.
- **Tầng chung, không phụ thuộc loại mã độc:** nhập báo cáo Any.Run, chuẩn hóa thành evidence (tiến trình, tệp, mạng, registry), IOC, kỹ thuật ATT&CK do Any.Run báo, kiểm tra từng nhận định có dẫn chứng, xuất báo cáo/SIEM. Tầng này chỉ đọc cấu trúc báo cáo nên áp dụng cho mẫu bất kỳ mà Any.Run chạy được.
- **Tầng luật tác động (`impact_analysis.py`):** đã có luật cho mã hóa dữ liệu/đòi tiền chuộc, ngăn khôi phục, đánh cắp thông tin (họ RedLine, Lumma, Vidar…), tự khởi động, né tránh phòng thủ, thực thi script, liên lạc C2, lây lan nội bộ, thả tệp thực thi. Vì vậy các loại như ransomware khác, stealer, loader, RAT, worm sẽ ra kết quả ở các nhóm này. Chưa có luật riêng cho đào tiền ảo, wiper (xóa dữ liệu không đòi tiền), rootkit, mã độc không tệp. Mẫu thuộc loại đó vẫn ra evidence và IOC nhưng nhóm tác động có thể thiếu hoặc chỉ ở mức chung ("thực thi lệnh"). Hệ thống ghi "chưa quan sát", không khẳng định "không xảy ra".
- **Từ khóa họ mã độc** (danh sách stealer, đuôi tệp bị mã hóa) là danh sách viết tay; họ mới ngoài danh sách sẽ không được gắn tên họ, trừ khi Any.Run tự gắn nhãn.
- **Đã kiểm chứng ở đâu:** bộ có nhãn 10 ca (Emotet, RedLine, WannaCry) và 9 ca đối chiếu sandbox (Emotet, RedLine). Chưa có số liệu cho RAT, miner, wiper, nên **không** nói hệ thống chính xác với mọi loại mã độc.
- **Cách mở rộng:** thêm một luật là thêm một hàm nhỏ trong `impact_analysis.py` cộng vài dòng test; không phải sửa agent hay giao diện. Phần mô phỏng hoạt động trên trang kết quả cũng phân loại theo từ khóa dòng lệnh nên cần bổ sung mẫu từ khóa tương tự.
- **Giới hạn cuối:** mọi thứ phụ thuộc Any.Run chạy được mẫu. Mẫu phát hiện môi trường ảo hoặc cần tương tác riêng thì báo cáo ít hành vi, hệ thống chỉ phân tích được những gì có trong báo cáo.

**Câu 27. Đăng nhập, phân quyền? Ai cũng duyệt được?**
*Trả lời:* Chưa có. Tên người duyệt là tự khai, SQLite lưu cục bộ, không chống người có quyền sửa cơ sở dữ liệu, không phù hợp triển khai đa người dùng công khai. Có cơ chế revision để tránh ghi đè quyết định cũ. Đây là hạn chế đã nêu trong tài liệu và là hướng phát triển (RBAC, ký số quyết định).

**Câu 28. Playbook "theo NIST" có nghĩa là tuân thủ NIST không?**
*Trả lời:* Không. Hệ thống tổ chức các hành động theo các pha của NIST SP 800-61 (và gắn chức năng CSF 2.0), nhưng đó là **ánh xạ nội bộ**, không phải chứng nhận tuân thủ; mã trong `analysis_pipeline.py` ghi rõ "local operational mapping; not a compliance certification". Các lệnh sinh ra là mẫu để chuyên viên xem xét, chưa kiểm chứng trên SIEM/EDR thật.

**Câu 29. Lệnh khắc phục sinh ra có thể sai không? Có kiểm thử chạy thật không?**
*Trả lời:* Có thể, và chưa chạy trên hệ thống thật. Giảm thiểu bằng cách: lệnh dùng đúng đối tượng của ca (tên task, đường dẫn), luôn có bước truy vấn xác minh trước, lưu cấu hình trước khi xóa để hoàn tác, và cần chuyên viên duyệt. Test tự động (611 ca) kiểm tra việc sinh lệnh nhưng không phải chạy trên máy nhiễm.

**Câu 30. Vì sao dùng DeepSeek? Đổi mô hình thì sao? Kết quả có lặp lại được không?**
*Trả lời:* DeepSeek rẻ, hỗ trợ đầu ra JSON và có cache prompt; hệ thống hỗ trợ cả Gemini, OpenAI, Ollama qua giao diện tương thích OpenAI. Nhiệt độ đặt 0,1 nhưng LLM không tái lập hoàn toàn: có lượt thành công, có lượt phải dùng luật. Thực nghiệm chỉ dùng **một mô hình**, nên chưa biết kết quả có giữ nguyên với mô hình khác (hạn chế). Cache phân tích dựa trên toàn bộ đầu vào, phiên bản pipeline, prompt và mô hình, và lưu ý "cache giống nhau không chứng minh LLM tái lập hoàn toàn".

## D5. Chất lượng báo cáo và chuẩn mực

**Câu 31. Số liệu bối cảnh (IBM 4,99 triệu USD, Verizon 48%) lấy ở đâu?**
*Trả lời:* Từ trang của IBM Cost of a Data Breach 2026 và Verizon DBIR 2026; chỉ dùng những số có thể đọc trực tiếp trên trang nguồn. **Hãy tự mở lại hai nguồn này** và đối chiếu trước khi nộp (có trong `DANH_SACH_RA_SOAT_TRUOC_KHI_NOP.md`) vì người viết chưa đọc bản PDF đầy đủ. Số liệu WannaCry lấy từ Cơ quan Kiểm toán Quốc gia Anh (NAO) và CISA.

**Câu 32. Chương 2 (các nghiên cứu liên quan) có công trình trong nước không?**
*Trả lời:* Không. Chương 2 chỉ gồm các công trình quốc tế đã kiểm chứng được. Nên nói thẳng: chúng em chưa tìm được công trình trong nước nào đủ sát đề tài để dẫn một cách đáng tin; nếu thầy có gợi ý, xin bổ sung.

**Câu 33. Đối chiếu nhiều sandbox, ML Random Forest và Ghidra có nằm trong yêu cầu đề tài không?**
*Trả lời:* Đề cương gốc nhắm tới nhập báo cáo, agent diễn giải IOC, chuỗi hành vi/ATT&CK, playbook NIST, duyệt của chuyên viên và báo cáo có bằng chứng. Đối chiếu nhiều sandbox là phần bổ sung ở giai đoạn hoàn thiện để tăng độ tin cậy. Random Forest là phần phụ từ trước và đã **bị gỡ** khỏi mã nguồn vì ngoài phạm vi (báo cáo chỉ nói học máy ở phần khảo sát, mục 2.2). Ghidra (dịch ngược) đã **bị gỡ** vì ngoài phạm vi: đề tài phân tích hành vi qua báo cáo sandbox, không dịch ngược mẫu.

**Câu 34. Số test pass có chứng minh hệ thống đúng không?**
*Trả lời:* Không. 600 test pass và độ phủ mã 86% chứng minh mã chạy đúng thiết kế (có cả mô phỏng API và LLM), không chứng minh phát hiện mã độc chính xác hay agent suy luận đúng. Độ đúng đo ở thực nghiệm có nhãn.

**Câu 35. Nếu có thêm ba tháng, các bạn làm gì?**
*Trả lời:* (1) Nhờ chuyên gia gán nhãn độc lập và hai người chấm, mở rộng bộ dữ liệu có nhãn và thêm mẫu lành tính; (2) kiểm tra lại độ phủ ATT&CK trên các mẫu **chưa** dùng để chọn danh sách chữ ký; (3) chạy nhiều lượt và lấy đa số, hoặc ràng buộc với luật, để ổn định mức tác động; (4) thử trên mô hình khác; (5) đăng nhập và phân quyền cho người duyệt; (6) thêm luật tác động cho các loại chưa có (đào tiền ảo, wiper, không tệp) và đo trên mẫu thuộc các loại đó.

## D6. Một số câu "bẫy" ngắn

| Câu hỏi | Trả lời ngắn |
|---|---|
| Sandbox khác antivirus chỗ nào? | Sandbox chạy mẫu và ghi hành vi, antivirus chủ yếu đối chiếu chữ ký/heuristic. |
| Hash có chứng minh mã độc không? | Không. Hash chỉ định danh tệp để tra cứu; muốn biết độc hại cần nguồn tình báo hoặc hành vi. |
| Tại sao không chặn mọi IOC? | Nhiều IOC là hạ tầng hợp lệ (Microsoft, CDN) hoặc dùng chung; chặn nhầm gây gián đoạn, chặn kill-switch giúp WannaCry mã hóa. |
| `T1685` là gì? | Kỹ thuật thay thế cho `T1562.001` trong ATT&CK 19.2; hệ thống tự gợi ý ID thay khi gặp mã đã bị thu hồi. |
| Vì sao có "confidence" hay "hypothesis"? | Luật suy từ artifact chỉ là giả thuyết; kỹ thuật ATT&CK do nguồn báo cáo thì ghi "reported, chưa kiểm độc lập". |
| Fallback là gì, có coi là thành công của AI? | Fallback là dùng kết quả luật khi AI lỗi; **không** tính là AI thành công, bảng thực nghiệm tách riêng. |
| Dữ liệu demo có thật không? | Ba demo Emotet/WannaCry/RedLine trong ứng dụng là **mô phỏng**; số liệu trong Chương 4 lấy từ báo cáo Any.Run thật. |
| Gặp loại mã độc khác ngoài ba demo thì sao? | Tầng nhập, evidence, IOC chạy chung; luật tác động hiện phủ mã hóa, stealer, tự khởi động, né tránh, C2, lây lan. Chưa có luật cho miner/wiper/không tệp. Xem Câu 26. |

---

# Phần E. Đánh giá

## E1. Điểm mạnh

1. **Thiết kế bám nguyên tắc "AI có kiểm soát".** Bằng chứng truy ngược được, bộ kiểm chứng đầu ra, công cụ chỉ đọc, phương án dự phòng và người duyệt. Đây là điểm khác biệt lớn nhất so với dán báo cáo vào chatbot.
2. **Trung thực khoa học hiếm thấy trong tiểu luận.** Báo cáo nói rõ: nhãn do AI gán, chỉ 2 hoặc 10 ca, chỗ nào sửa sau khi xem kết quả, chỗ nào agent không hơn luật, chỗ nào số liệu lệch (61 so với 38/54).
3. **Thực nghiệm có thiết kế thật.** Ba cấu hình (luật, LLM một lượt, agent), nhãn commit trước khi chạy, đo chi phí và token, rà nhãn bởi hai người, đối chiếu với sandbox độc lập.
4. **Xử lý an toàn trong ứng phó.** Phân loại đích mạng theo vai trò, ngoại lệ kill-switch, `must_not_block`, lệnh có xác minh trước và hoàn tác.
5. **Hoàn chỉnh về kỹ thuật.** Ứng dụng web chạy được, nhiều định dạng nhập/xuất, 600 test pass và độ phủ 86%, mã nguồn có cấu trúc rõ.
6. **Tài liệu và báo cáo đầy đủ.** Mở đầu, Chương 1–5, Kết luận, danh mục hình/bảng, 34 tài liệu tham khảo.

## E2. Điểm yếu (và cách trả lời khi bị hỏi)

| # | Điểm yếu | Mức độ | Gợi ý xử lý |
|---|---|---|---|
| 1 | Bộ dữ liệu có nhãn nhỏ (2 rồi 10 ca), chủ yếu 3 họ mã độc | Cao | Nói rõ là nghiên cứu tình huống; không dùng từ "độ chính xác tổng quát" |
| 2 | Nhãn và rubric do AI gán/chấm, chưa có chuyên gia độc lập | Cao | Nêu hai người đã rà (34/34 trùng) và chỉ ra là hướng phát triển |
| 3 | Agent không vượt luật về độ đúng của quyết định có cấu trúc | Cao | Chuẩn bị sẵn câu 18; nhấn vào diễn giải, hoàn tất ổn định, dẫn chứng |
| 4 | Mức tác động đúng 6/6 chủ yếu nhờ sửa theo nhãn | Trung bình | Đã ghi rõ; đừng khoe con số này như bằng chứng agent giỏi |
| 5 | Độ phủ ATT&CK thấp; đo lại trên cùng dữ liệu đã dùng để chọn chữ ký | Trung bình | Câu 14; đề xuất kiểm tra trên mẫu chưa dùng |
| 6 | Chỉ một mô hình (DeepSeek); phụ thuộc mạng và chi phí API | Trung bình | Nêu hỗ trợ nhiều nhà cung cấp, chưa đo |
| 7 | Phụ thuộc Any.Run (gói Free khóa xuất, trang công khai chỉ trả tóm tắt) | Trung bình | Nêu rõ trong hạn chế; đã bổ sung nhập HTML và VirusTotal |
| 8 | Không phân tích mã độc sâu, chỉ làm trên báo cáo sandbox | Trung bình | Câu 2 |
| 9 | Chưa có xác thực người duyệt; SQLite cục bộ | Thấp đến trung bình | Câu 27 |
| 10 | Lệnh ứng phó chưa kiểm chứng trên SIEM/EDR hay máy thật | Trung bình | Câu 29 |
| 11 | Agent có thể phát biểu sai số liệu (61 so với 38/54) | Trung bình | Câu 22 |
| 12 | Hạn 45 giây trên web, nhiều ca vượt hạn nên phải dùng luật | Thấp đến trung bình | Câu 19, 20 |
| 13 | Chương 2 thiếu công trình trong nước | Thấp | Câu 32 |

## E3. Đã đúng đề tài chưa

Đề tài: *AI Agent hỗ trợ phân tích mã độc và phản ứng sự cố an ninh mạng*. Đối chiếu từng yêu cầu (nhận xét của người viết tài liệu này):

| Yêu cầu | Mức đáp ứng | Nhận xét |
|---|---|---|
| Có **AI Agent** | Đạt | Vòng lặp gọi công cụ nhiều bước, chọn công cụ, tự sửa khi bị từ chối. Là agent có giới hạn trên một mô hình, không phải nhiều agent tự trị. |
| **Hỗ trợ phân tích mã độc** | Đạt một phần | Phân tích hành vi qua báo cáo sandbox, trích IOC, ATT&CK, tác động, thêm đối chiếu sandbox. Không tự chạy mẫu, không dịch ngược. |
| **Phản ứng sự cố** | Đạt (mức hỗ trợ quyết định) | Playbook NIST, hành động riêng từng ca, người duyệt, xuất báo cáo, quy tắc SIEM. Không có thực thi tự động, đó là chủ ý. |
| Có **đánh giá thực nghiệm** | Đạt, nhưng quy mô nhỏ | Thiết kế tốt, dữ liệu ít, nhãn do AI. |
| Phù hợp **tiểu luận chuyên ngành** | Đạt | Phạm vi, tài liệu, thực nghiệm và trung thực về hạn chế đều đủ cho cấp tiểu luận. |

**Kết luận:** dự án đúng hướng và đúng đề tài. Chỗ cần cẩn thận về cách nói là chữ **"phân tích mã độc"**: nên diễn đạt là "phân tích hành vi mã độc từ báo cáo sandbox", đừng để người nghe hiểu là hệ thống tự dịch ngược hay tự phát hiện mã độc.

## E4. Điểm số (ước lượng của người viết, không phải điểm chính thức)

Điểm do giáo viên cho phụ thuộc rubric của khoa và cách bạn trình bày, nên dưới đây chỉ để hình dung. Nếu một giáo viên phản biện chấm theo thang 10:

| Tiêu chí | Gợi ý | Lý do |
|---|---|---|
| Tính cấp thiết, mục tiêu | 8 | Bài toán thực tế, nêu rõ |
| Nội dung kỹ thuật, khối lượng | 8,5 đến 9 | Hệ thống lớn, hoàn chỉnh, có phần mở rộng |
| Thực nghiệm và đánh giá | 7 đến 7,5 | Thiết kế tốt nhưng dữ liệu nhỏ, nhãn do AI |
| Trình bày báo cáo | 8 | Đầy đủ, đúng mẫu, trung thực; cần rà lỗi nhỏ |
| Trả lời phản biện | tùy bạn | Phần này bạn quyết định, xem Phần F |

Khoảng hợp lý: **khoảng 7,5 đến 8,5**. Phần dễ mất điểm nhất là câu 16 và 18 (nhãn do AI; agent không hơn luật). Trả lời thẳng thắn và có số liệu thì thường được điểm, trả lời né tránh thì mất điểm.

---

# Phần F. Lời khuyên khi bảo vệ

1. **Nắm chắc năm ý cốt lõi ở A3** và biết chỉ ra từng ý trong code (`evidence.py`, `analysis_pipeline.py`, `case_agent.py::validate_assessment`, `response_policy.py`, `case_store.py::review_action`).
2. **Chuẩn bị demo**: mở ứng dụng, chạy WannaCry demo, cho xem trang Bằng chứng nguồn (JSON Pointer), Kế hoạch khắc phục (duyệt một hành động), IOC & SIEM (không chặn gì), và trang Kết quả thực nghiệm.
3. **Nói con số kèm giới hạn.** Ví dụ: "6/6 so với 2/6 lượt hoàn tất trên 2 ca, 3 lượt mỗi ca, chưa phải độ chính xác tổng quát."
4. **Không né điểm yếu.** Nói trước các điểm 1, 2, 3 ở E2 trước khi thầy hỏi: phần lớn thầy sẽ đánh giá cao.
5. **Thống nhất trước hai nhóm số**: (a) 61 so với 38/54 tệp bị mã hóa; (b) 13/16 so với 14/16 bước ở hình và bảng.
6. **Phân vai giữa hai người**: ai trả lời phần kỹ thuật (evidence, agent, kiểm chứng), ai trả lời phần thực nghiệm (nhãn, số liệu, hạn chế).
7. **Tự mở lại** các nguồn bên ngoài trong báo cáo (IBM, Verizon, NAO, CISA) và đọc lại Lời cảm ơn, Tóm tắt, Chương 2, mục 3.1 vì các phần này do công cụ soạn.
