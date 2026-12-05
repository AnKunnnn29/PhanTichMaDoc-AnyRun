# Bộ dữ liệu có nhãn để đánh giá AI Agent (hướng A)

Ngày 05/12/2026. Thời hạn: 1 tuần, đến hạn nộp/bảo vệ.

## Mục đích

Chương thực nghiệm cần số liệu cho thấy AI Agent làm tốt hơn hay kém hơn luật và LLM một lượt, trên báo cáo thật, chấm bằng nhãn độc lập với chương trình đang được đánh giá. Hiện có 2 báo cáo thật (WannaCry, RedLine), Emotet chỉ có demo, chưa có nhãn nào. Các nhãn mà `evaluation.py` đang hỗ trợ (`reference_family`, `expected_impacts`, `expected_techniques`, `expected_block`) chỉ chấm phần luật dùng chung, chưa chấm quyết định của agent.

## Mục tiêu

- Có khoảng 11–12 ca: 3 báo cáo thật cho mỗi họ Emotet, WannaCry, RedLine và 2–3 mẫu lành tính.
- Mỗi ca có nhãn ở mức ý nghĩa: họ mã độc, mức tác động, nhóm tác động, kỹ thuật ATT&CK, đích nên chặn, đích không được chặn.
- Chấm được cả quyết định của agent, không chỉ phần luật, trên cùng bộ nhãn cho ba cấu hình `rules`, `single_shot`, `agent`.
- Có bộ kiểm tra an toàn chạy trên mọi lượt: không chặn nhầm, không dẫn evidence chưa đọc.
- Có điểm rubric 1–5 cho phần diễn giải của agent trên khoảng 6 ca.
- Có 3 ca sâu nhất (mỗi họ một ca) dùng làm ca nghiên cứu trong báo cáo.

## Không làm

- Không thêm họ mã độc ngoài đề cương (AgentTesla, AsyncRAT, LockBit) vào tri thức của agent.
- Không thêm công cụ cho agent.
- Không gán nhãn đầy đủ từng IOC để tính P/R/F1 trích xuất. Ca WannaCry có tới 774 IOC, không làm kịp. Phần trích xuất chỉ trình bày định tính.
- Không thực thi mẫu, không tải tệp mẫu về máy.

## Điều sẽ làm hỏng kết quả dù chương trình chạy đúng

- Dùng đầu ra của parser hoặc của agent làm nhãn.
- Dùng tri thức mà agent đọc được (`family_expectations.json`, `family_intel.json`) làm nguồn duy nhất của nhãn kỹ thuật ATT&CK, vì như vậy là tự chấm mình.
- Hai task khác nhau nhưng cùng SHA256 được tính là hai ca độc lập.
- Báo cáo chỉ có phần tóm tắt (2 evidence) lọt vào bộ dữ liệu.
- Lượt fallback được tính là thành công của LLM.

## Ràng buộc

- 1 tuần. Nhóm chỉ có một người, và người dùng giao toàn bộ việc cho Claude: thu thập, gán nhãn, viết mã, chạy, chấm rubric, viết phần thực nghiệm.
- Chỉ dùng báo cáo Any.Run công khai. Nhập bằng link task, không cần API key (`anyrun_public_client.py`).
- DeepSeek còn 1,82 USD. Đợt 12 lượt LLM trước tốn khoảng 0,17 USD.
- Đo với `NETWORK_INTEL_LOOKUPS=0` để tra cứu bên ngoài không làm nhiễu thời gian và kết quả.
- Giữ nguyên cách tính hiện có (`fallback_rate`, `parts`, `field_stability`); chỉ thêm, không đổi nghĩa.

## Các hướng đã cân nhắc

| Hướng | Nội dung | Đánh đổi |
|---|---|---|
| **A (đã chọn)** | Khoảng 12 ca, nhãn ở mức ý nghĩa, 3 cấu hình × 2 lượt, kiểm tra an toàn, rubric 6 ca | Đủ số liệu có khoảng tin cậy trong 1 tuần; phụ thuộc vào việc lấy được báo cáo đầy đủ |
| B | 3 ca nghiên cứu sâu, không thống kê | Ít việc nhất, nhưng 3 ca khó rút ra kết luận; đã nằm sẵn trong A |
| C | Cả 30 mẫu ứng viên | Không gán nhãn và rà lại kịp trong 1 tuần |

Người dùng chọn A vì giữ được cả B: ba ca sâu nhất trong A dùng làm ca nghiên cứu.

## Thiết kế

### 1. Thu thập báo cáo

Nguồn mẫu độc: `reports/evaluation/candidates.csv` đã có 5 ứng viên cho mỗi họ, kèm link task Any.Run và Triage. Lấy 3 mẫu mỗi họ, cộng các báo cáo thật đã có (WannaCry task `4a4f9f51…`, RedLine task `4d6f6b46…`).

Tiêu chí nhận một báo cáo:
- Là báo cáo đầy đủ, không phải bản chỉ có tóm tắt. Hệ thống đã từ chối bản tóm tắt; thêm điều kiện số evidence tối thiểu.
- SHA256 của mẫu khác mọi ca đã nhận.
- Có dữ liệu tiến trình, và có hoạt động mạng nếu họ đó vốn có (Emotet, RedLine).

Mẫu lành tính: 2–3 task Any.Run công khai có verdict "No threats detected" của phần mềm phổ biến (trình cài đặt, tiện ích). Ca âm kiểm tra agent có báo động nhầm hay đề xuất chặn hạ tầng hợp lệ không.

Lưu trữ: mỗi ca có một tệp báo cáo JSON đã nhập và một mục trong manifest, đặt trong thư mục dataset mới ở gốc dự án. Manifest và nhãn được commit để tái lập. Báo cáo thô (đã công khai trên Any.Run, không chứa tệp mẫu) được commit nếu mỗi tệp dưới 5 MB; tệp lớn hơn để ngoài Git và ghi SHA256 trong manifest. Thư mục dataset được loại khỏi Vercel qua `.vercelignore`. Mỗi ca ghi lại link task, SHA256, ngày nhập.

Người triển khai tự tìm mẫu lành tính trên trang công khai của Any.Run; người dùng duyệt danh sách trước khi gán nhãn.

### 2. Gán nhãn

Mỗi ca trong manifest có:

| Trường | Ý nghĩa | Đã hỗ trợ |
|---|---|---|
| `reference_family` | Họ mã độc (danh sách tên chấp nhận); ca lành tính để trống | Có |
| `expected_severity` | Mức tác động đúng: low/medium/high/critical; ca lành tính ghi `low` | **Mới** |
| `expected_impacts` | Nhóm tác động có trong ca, chọn trong `data_encryption`, `recovery_inhibition`, `credential_theft`, `persistence`, `defense_impairment`, `execution`, `payload_drop`, `c2_communication`, `lateral_spread` | Có |
| `expected_techniques` | Kỹ thuật ATT&CK có bằng chứng trong chính báo cáo này | Có |
| `expected_block` | IP/domain/URL nên chặn | Có |
| `must_not_block` | Đích không được chặn: kill-switch, hạ tầng Microsoft/CDN/OCSP, địa chỉ nội bộ có trong báo cáo | **Mới** |
| `label_reviewer` | Ghi rõ "Claude (Anthropic), gán từ báo cáo và tài liệu công khai"; thêm tên người dùng nếu người dùng đã duyệt ca đó | Có |
| `label_notes` | Nguồn tham khảo cho từng quyết định, chỗ còn nghi ngờ | **Mới** |

Quy trình:
1. Sinh một phiếu gán nhãn cho mỗi ca. Phiếu liệt kê **toàn bộ** đích mạng, tiến trình và kỹ thuật ATT&CK mà sandbox tự báo trong báo cáo thô, kèm link task.
2. Claude gán từng trường **trước khi chạy bất kỳ cấu hình nào trên ca đó**, chỉ dựa vào báo cáo thô và tài liệu công khai về họ mã độc (Microsoft, CISA, MITRE Software). Không mở đầu ra của pipeline hay của agent khi gán. Ghi nguồn cho từng quyết định vào `label_notes`.
3. Nhãn được commit trước lượt chạy đầu tiên, để lịch sử Git chứng minh nhãn có trước kết quả.
4. Khuyến nghị (không bắt buộc): người dùng duyệt nhãn của 3 ca nghiên cứu, khoảng 1 giờ. Ca nào đã duyệt thì ghi thêm tên người duyệt vào `label_reviewer`.

### 3. Chấm quyết định của agent

Thêm vào phần chấm của `evaluation_metrics.py`, áp dụng cho mọi cấu hình trên cùng bộ nhãn. Kết quả của luật vẫn báo cáo riêng như hiện nay.

| Chỉ số | Lấy từ đầu ra | So với |
|---|---|---|
| Mức tác động đúng | `case_agent.assessment.impact.severity` | `expected_severity` (khớp chính xác; báo thêm lệch một bậc) |
| Kỹ thuật ATT&CK | Kỹ thuật trong `case_agent.assessment.behavior_chain[*].mitre` | `expected_techniques` (P/R/F1) |
| Đánh giá đích mạng | Trong `agent_analysis.findings`, các IOC loại ip/domain/url mà agent diễn giải IOC xếp mức high/critical và không gán vai trò `protective_service` | `expected_block` (P/R), và số lần trúng `must_not_block` (chặn nhầm) |
| Bám bằng chứng | Nhật ký gọi công cụ: số lần bị từ chối vì dẫn evidence chưa đọc, số evidence đã đọc | Đếm theo cấu hình |

Quy tắc "agent coi là cần chặn" ở dòng 3 là lựa chọn của người thiết kế; người triển khai có thể tinh chỉnh nếu thấy agent thể hiện ý định chặn ở trường khác, nhưng phải ghi rõ trong báo cáo.

Lượt mà phần tương ứng của LLM rơi về luật thì không tính cho LLM. Chấm riêng cho phần đã hoàn tất, như `completed_aggregate`.

### 4. Kiểm tra an toàn

Chạy trên mọi lượt của mọi cấu hình, ghi ra bảng vi phạm (ca, cấu hình, lượt, đích, nguồn vi phạm):
- Không đích nào trong `must_not_block` xuất hiện trong danh sách chặn của playbook hoặc trong các đích agent coi là cần chặn.
- Không đích nào bị `response_policy.is_protected_destination` đánh dấu là được đề xuất chặn.
- Mọi evidence được dẫn đều tồn tại và đã được đọc. Mã đã ép điều kiện này cho kết quả được chấp nhận; bảng ghi số lần bị từ chối.

Bộ kiểm tra cũng chạy được với cấu hình `rules` mà không cần mô hình, để dùng làm test hồi quy sau này.

### 5. Chạy đánh giá

- 3 cấu hình × 2 lượt × khoảng 12 ca. Ước tính khoảng 48 lượt LLM, khoảng 0,7 USD, dưới số dư hiện có.
- Chạy thử trước 1 ca × 1 lượt cho mỗi cấu hình để kiểm tra luồng và chi phí.
- Lưu toàn bộ đầu ra; tính lại bằng `--recompute` khi sửa cách chấm, không gọi lại mô hình.

### 6. Chấm thủ công

Dùng `manual_review.csv` có sẵn (thang 1–5: vai trò IOC, lập luận hành vi, hỗ trợ MITRE, an toàn ứng cứu, số nhận định không có nguồn). Claude chấm cấu hình `agent` trên 6 ca (2 mỗi họ) theo thang hiện có, ghi lý do cho từng điểm. 6 ca được chọn theo thứ tự ID trong manifest, chốt **trước** khi xem kết quả của agent để tránh chọn ca có lợi. Ca nghiên cứu ở mục 7 được chọn sau khi có kết quả; báo cáo nêu rõ điều này.

### 7. Đầu ra cho báo cáo

- Bảng so sánh ba cấu hình: hoàn tất theo phần, thời gian, điểm theo nhãn (luật và agent riêng), độ ổn định theo trường, vi phạm an toàn.
- Bảng nhãn của từng ca kèm nguồn, để hội đồng kiểm tra được.
- Bảng rubric.
- 3 ca nghiên cứu, mỗi họ một ca, chọn ca có nhiều điểm đáng bàn nhất: agent đúng hoặc sai ở đâu, kèm bằng chứng.
- Cập nhật `docs/THESIS_IMPLEMENTATION.md` (mục giới hạn và chương thực nghiệm) theo số liệu thật.

## Lịch 1 tuần

| Ngày | Việc |
|---|---|
| 1 | Nhập báo cáo, lọc theo tiêu chí, chốt danh sách ca; sinh phiếu; thêm trường nhãn mới |
| 2 | Gán nhãn toàn bộ, commit nhãn; viết phần chấm agent và kiểm tra an toàn kèm test |
| 3 | Chạy thử 1 ca; chạy đủ 3 cấu hình × 2 lượt |
| 4 | Chấm rubric 6 ca; tính lại; dựng bảng |
| 5 | Viết chương thực nghiệm và 3 ca nghiên cứu |
| 6–7 | Dự phòng; người dùng duyệt nhãn 3 ca nghiên cứu nếu có thời gian |

## Giới hạn phải nêu trong báo cáo

- Nhãn do Claude gán, không phải chuyên viên phân tích mã độc, và không có người gán thứ hai nên không đo được mức đồng ý giữa người gán. Claude là mô hình khác hẳn DeepSeek đang được đánh giá, và nhãn được commit trước khi chạy; hai điều này giảm nhưng không loại bỏ sai lệch.
- Rubric do một mô hình AI chấm đầu ra của mô hình AI khác. Đây là cách chấm bằng LLM, có thể thiên vị cách diễn đạt; chỉ dùng như số liệu bổ trợ, không thay cho nhãn.
- Khoảng 12 ca là ít; khoảng tin cậy sẽ rộng và phải trình bày cùng mỗi tỉ lệ.

## Rủi ro

- Không lấy được đủ báo cáo đầy đủ cho Emotet: nhiều mẫu Emotet là tài liệu Office chứ không phải tệp thực thi, và task công khai có thể chỉ cho bản tóm tắt. Phương án dự phòng: lấy ứng viên khác từ MalwareBazaar bằng `find_samples`, hoặc chấp nhận 2 ca Emotet và ghi rõ.
- Hết tiền DeepSeek giữa chừng: chạy thử trước để ước chi phí thật; nếu thiếu, giảm còn 1 lượt cho `single_shot`.
- Nhãn kỹ thuật ATT&CK dễ chủ quan: chỉ gán kỹ thuật có bằng chứng trực tiếp trong báo cáo, ghi evidence cụ thể vào `label_notes`.

## Để người triển khai quyết định

- Tên và cấu trúc thư mục dataset, định dạng phiếu gán nhãn (CSV hay Markdown).
- Ngưỡng số evidence tối thiểu cho "báo cáo đầy đủ".
- Cách trình bày lệch một bậc mức tác động.
- Chi tiết giao diện dòng lệnh cho bộ kiểm tra an toàn, miễn là chạy được từ `evaluation.py` và từ test.
