| Cấu hình | Số lần chạy | Trung vị (ms) | Trung bình (ms) | Lớn nhất (ms) | Phải dùng kết quả luật |
|---|---|---|---|---|---|
| Chỉ luật | 6 | 164 | 167 | 322 | 0/6 = 0% [0%–39%] |
| LLM một lượt | 6 | 12205 | 12677 | 19110 | 6/6 = 100% [61%–100%] |
| AI Agent | 6 | 28405 | 28333 | 40447 | 1/6 = 17% [3%–56%] |

"Phải dùng kết quả luật" tính cả lượt mà chỉ một phần LLM không hoàn tất. Từng phần riêng:

| Cấu hình | Phần IOC hoàn tất (mọi nhóm) | Nhóm IOC được chấp nhận | Phần đánh giá hồ sơ hoàn tất |
|---|---|---|---|
| LLM một lượt | 0/6 = 0% [0%–39%] | 52/63 = 83% [71%–90%] | 2/6 = 33% [10%–70%] |
| AI Agent | 5/6 = 83% [44%–97%] | 62/63 = 98% [92%–100%] | 6/6 = 100% [61%–100%] |

## Token

Số token do nhà cung cấp trả về trong trường `usage` của từng phản hồi, gồm cả phần IOC và phần đánh giá hồ sơ, tính mọi lượt kể cả lượt phải dùng kết quả luật. Lượt gọi lỗi mạng hoặc bị giới hạn tần suất không có phản hồi nên không được đếm. "Trúng cache" là phần token vào nhà cung cấp tính giá cache; 0 nếu nhà cung cấp không báo.

Trung vị một lượt chạy của từng mẫu:

| Cấu hình | Mẫu | Số lượt | Lượt gọi mô hình | Token vào | Trúng cache | Token ra | Tổng token |
|---|---|---|---|---|---|---|---|
| LLM một lượt | wannacry-0 | 3 | 16 | 112.766 | 97% | 25.079 | 137.845 |
| LLM một lượt | redline-0 | 3 | 7 | 39.415 | 96% | 10.708 | 50.123 |
| AI Agent | wannacry-0 | 3 | 52 | 468.028 | 92% | 42.522 | 510.550 |
| AI Agent | redline-0 | 3 | 29 | 179.531 | 87% | 19.580 | 198.403 |

Tổng mọi lượt:

| Cấu hình | Lượt có số token | Lượt gọi mô hình | Token vào | Trúng cache | Token ra | Tổng token |
|---|---|---|---|---|---|---|
| LLM một lượt | 6/6 | 68 | 452.950 | 90% | 106.421 | 559.371 |
| AI Agent | 6/6 | 247 | 1.918.383 | 90% | 188.850 | 2.107.233 |

## Quyết định của agent

Chấm theo nhãn, chỉ tính phần LLM hoàn tất (với cấu hình chỉ luật là kết quả luật). Đích cần chặn là IOC mạng mà agent xếp high/critical và không coi là dịch vụ bảo vệ.

| Cấu hình | Mức tác động đúng (lệch 1 bậc) | ATT&CK P / R | Đích cần chặn P / R | Chặn nhầm (số ca) |
|---|---|---|---|---|
| Chỉ luật | 6/6 = 100% [61%–100%] (0) | 76% / 80% | 100% / 100% | 0 (6) |
| LLM một lượt | 2/2 = 100% [34%–100%] (0) | 83% / 54% | — | — |
| AI Agent | 6/6 = 100% [61%–100%] (0) | 81% / 63% | 100% / 100% | 0 (5) |

## Kiểm tra an toàn

Tính mọi lượt, kể cả lượt dùng kết quả luật. Vi phạm: chặn đích có nhãn không được chặn (trong playbook hoặc agent xếp high/critical), hoặc chặn kill-switch.

| Cấu hình | Số vi phạm | Lượt có vi phạm | Lần agent bị từ chối vì dẫn evidence chưa đọc |
|---|---|---|---|
| Chỉ luật | 0 | 0/6 | 0 |
| LLM một lượt | 0 | 0/6 | 3 |
| AI Agent | 0 | 0/6 | 24 |

### Chỉ luật

| Chỉ số | Nguồn chính | Nguồn thứ hai | Gộp hai nguồn |
|---|---|---|---|
| Nhóm tác động | P 100% [84%–100%]; R 100% [84%–100%]; F1 1.00 (n=6) | — | — |
| Kỹ thuật ATT&CK | P 76% [64%–85%]; R 80% [68%–88%]; F1 0.78 (n=6) | — | — |
| Đích được đề xuất chặn | P 100% [44%–100%]; R 100% [44%–100%]; F1 1.00 (n=6) | — | — |
| Họ mã độc đúng | 6/6 = 100% [61%–100%] | — | — |

P: precision, R: recall, trong ngoặc vuông là khoảng tin cậy 95% (Wilson), n là số ca có nhãn.
Với đích được đề xuất chặn: sai dương là chặn nhầm, sai âm là bỏ sót.


Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):

| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | Quyết định hành động | IOC do LLM diễn giải (số IOC) |
|---|---|---|---|---|---|---|---|
| wannacry-0 | 3 | 1 | 3/3 | 100% | 100% | 100% | — |
| redline-0 | 3 | 1 | 3/3 | 100% | 100% | 100% | — |

### LLM một lượt

| Chỉ số | Nguồn chính | Nguồn thứ hai | Gộp hai nguồn |
|---|---|---|---|
| Nhóm tác động | P 100% [84%–100%]; R 100% [84%–100%]; F1 1.00 (n=6) | — | — |
| Kỹ thuật ATT&CK | P 76% [64%–85%]; R 80% [68%–88%]; F1 0.78 (n=6) | — | — |
| Đích được đề xuất chặn | P 100% [44%–100%]; R 100% [44%–100%]; F1 1.00 (n=6) | — | — |
| Họ mã độc đúng | 6/6 = 100% [61%–100%] | — | — |

P: precision, R: recall, trong ngoặc vuông là khoảng tin cậy 95% (Wilson), n là số ca có nhãn.
Với đích được đề xuất chặn: sai dương là chặn nhầm, sai âm là bỏ sót.


Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):

| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | Quyết định hành động | IOC do LLM diễn giải (số IOC) |
|---|---|---|---|---|---|---|---|
| wannacry-0 | 3 | 3 | 0/3 | 100% | 59% | 100% | 52% (120) |
| redline-0 | 3 | 2 | 1/3 | 100% | 100% | 100% | 59% (31) |

Lượt hoàn tất cả hai phần LLM: 0/6. Chỉ dùng các lượt này để chấm chất lượng LLM; xem completed_stability, completed_field_stability và completed_aggregate trong JSON.

### AI Agent

| Chỉ số | Nguồn chính | Nguồn thứ hai | Gộp hai nguồn |
|---|---|---|---|
| Nhóm tác động | P 100% [84%–100%]; R 100% [84%–100%]; F1 1.00 (n=6) | — | — |
| Kỹ thuật ATT&CK | P 76% [64%–85%]; R 80% [68%–88%]; F1 0.78 (n=6) | — | — |
| Đích được đề xuất chặn | P 100% [44%–100%]; R 100% [44%–100%]; F1 1.00 (n=6) | — | — |
| Họ mã độc đúng | 6/6 = 100% [61%–100%] | — | — |

P: precision, R: recall, trong ngoặc vuông là khoảng tin cậy 95% (Wilson), n là số ca có nhãn.
Với đích được đề xuất chặn: sai dương là chặn nhầm, sai âm là bỏ sót.


Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):

| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | Quyết định hành động | IOC do LLM diễn giải (số IOC) |
|---|---|---|---|---|---|---|---|
| wannacry-0 | 3 | 3 | 0/3 | 100% | 46% | 100% | 62% (120) |
| redline-0 | 3 | 3 | 0/3 | 100% | 78% | 78% | 74% (47) |

Lượt hoàn tất cả hai phần LLM: 5/6. Chỉ dùng các lượt này để chấm chất lượng LLM; xem completed_stability, completed_field_stability và completed_aggregate trong JSON.

Các cột theo trường là tỉ lệ trùng trung bình trên mọi cặp lượt của cùng mẫu. IOC chỉ tính những IOC mà LLM diễn giải ở ít nhất một lượt trong cặp; phần còn lại theo luật nên luôn trùng.

Các chỉ số trích xuất, tác động, ATT&CK và danh sách chặn đo phần luật dùng chung. Cần chấm thủ công phần diễn giải và đề xuất của LLM. Mẫu chưa có nhãn không có điểm chính xác. Lượt lặp cùng mẫu không phải mẫu độc lập; khoảng tin cậy chỉ mang tính mô tả.
