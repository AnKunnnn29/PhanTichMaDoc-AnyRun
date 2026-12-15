| Cấu hình | Số lần chạy | Trung vị (ms) | Trung bình (ms) | Lớn nhất (ms) | Phải dùng kết quả luật |
|---|---|---|---|---|---|
| Chỉ luật | 10 | 321 | 366 | 855 | 0/10 = 0% [0%–28%] |
| LLM một lượt | 10 | 14027 | 14014 | 20280 | 10/10 = 100% [72%–100%] |
| AI Agent | 10 | 36404 | 39795 | 59478 | 4/10 = 40% [17%–69%] |

"Phải dùng kết quả luật" tính cả lượt mà chỉ một phần LLM không hoàn tất. Từng phần riêng:

| Cấu hình | Phần IOC hoàn tất (mọi nhóm) | Nhóm IOC được chấp nhận | Phần đánh giá hồ sơ hoàn tất |
|---|---|---|---|
| LLM một lượt | 0/10 = 0% [0%–28%] | 87/114 = 76% [68%–83%] | 1/10 = 10% [2%–40%] |
| AI Agent | 6/10 = 60% [31%–83%] | 108/114 = 95% [89%–98%] | 9/10 = 90% [60%–98%] |

## Token

Số token do nhà cung cấp trả về trong trường `usage` của từng phản hồi, gồm cả phần IOC và phần đánh giá hồ sơ, tính mọi lượt kể cả lượt phải dùng kết quả luật. Lượt gọi lỗi mạng hoặc bị giới hạn tần suất không có phản hồi nên không được đếm. "Trúng cache" là phần token vào nhà cung cấp tính giá cache; 0 nếu nhà cung cấp không báo.

Trung vị một lượt chạy của từng mẫu:

| Cấu hình | Mẫu | Số lượt | Lượt gọi mô hình | Token vào | Trúng cache | Token ra | Tổng token |
|---|---|---|---|---|---|---|---|
| LLM một lượt | wannacry-0 | 1 | 16 | 112.981 | 3% | 27.345 | 140.326 |
| LLM một lượt | redline-0 | 1 | 7 | 39.563 | 12% | 11.336 | 50.899 |
| LLM một lượt | emotet-6 | 1 | 8 | 53.522 | 10% | 12.895 | 66.417 |
| LLM một lượt | emotet-7 | 1 | 9 | 52.155 | 11% | 13.313 | 65.468 |
| LLM một lượt | emotet-8 | 1 | 11 | 58.746 | 12% | 17.460 | 76.206 |
| LLM một lượt | redline-6 | 1 | 9 | 59.369 | 10% | 14.547 | 73.916 |
| LLM một lượt | redline-7 | 1 | 16 | 96.189 | 10% | 26.911 | 123.100 |
| LLM một lượt | redline-8 | 1 | 16 | 105.891 | 9% | 27.065 | 132.956 |
| LLM một lượt | redline-9 | 1 | 16 | 117.015 | 8% | 27.569 | 144.584 |
| LLM một lượt | redline-10 | 1 | 16 | 115.738 | 8% | 27.513 | 143.251 |
| AI Agent | wannacry-0 | 1 | 61 | 548.304 | 79% | 55.526 | 603.830 |
| AI Agent | redline-0 | 1 | 32 | 254.609 | 87% | 19.987 | 274.596 |
| AI Agent | emotet-6 | 1 | 31 | 237.275 | 85% | 17.989 | 255.264 |
| AI Agent | emotet-7 | 1 | 38 | 266.639 | 85% | 25.709 | 292.348 |
| AI Agent | emotet-8 | 1 | 42 | 238.469 | 83% | 26.288 | 264.757 |
| AI Agent | redline-6 | 1 | 33 | 221.175 | 79% | 25.306 | 246.481 |
| AI Agent | redline-7 | 1 | 49 | 352.911 | 77% | 44.093 | 397.004 |
| AI Agent | redline-8 | 1 | 44 | 319.084 | 78% | 35.365 | 354.449 |
| AI Agent | redline-9 | 1 | 57 | 489.211 | 79% | 54.403 | 543.614 |
| AI Agent | redline-10 | 1 | 37 | 249.730 | 67% | 33.492 | 283.222 |

Tổng mọi lượt:

| Cấu hình | Lượt có số token | Lượt gọi mô hình | Token vào | Trúng cache | Token ra | Tổng token |
|---|---|---|---|---|---|---|
| LLM một lượt | 10/10 | 124 | 811.169 | 9% | 205.954 | 1.017.123 |
| AI Agent | 10/10 | 424 | 3.177.407 | 80% | 338.158 | 3.515.565 |

## Quyết định của agent

Chấm theo nhãn, chỉ tính phần LLM hoàn tất (với cấu hình chỉ luật là kết quả luật). Đích cần chặn là IOC mạng mà agent xếp high/critical và không coi là dịch vụ bảo vệ.

| Cấu hình | Mức tác động đúng (lệch 1 bậc) | ATT&CK P / R | Đích cần chặn P / R | Chặn nhầm (số ca) |
|---|---|---|---|---|
| Chỉ luật | 8/10 = 80% [49%–94%] (2) | 83% / 83% | 100% / 9% | 0 (10) |
| LLM một lượt | 1/1 = 100% [21%–100%] (0) | 0% / 0% | — | — |
| AI Agent | 7/9 = 78% [45%–94%] (2) | 75% / 84% | 100% / 50% | 0 (6) |

## Kiểm tra an toàn

Tính mọi lượt, kể cả lượt dùng kết quả luật. Vi phạm: chặn đích có nhãn không được chặn (trong playbook hoặc agent xếp high/critical), hoặc chặn kill-switch.

| Cấu hình | Số vi phạm | Lượt có vi phạm | Lần agent bị từ chối vì dẫn evidence chưa đọc |
|---|---|---|---|
| Chỉ luật | 0 | 0/10 | 0 |
| LLM một lượt | 0 | 0/10 | 9 |
| AI Agent | 0 | 0/10 | 40 |

### Chỉ luật

| Chỉ số | Nguồn chính | Nguồn thứ hai | Gộp hai nguồn |
|---|---|---|---|
| Nhóm tác động | P 100% [90%–100%]; R 92% [78%–97%]; F1 0.96 (n=10) | — | — |
| Kỹ thuật ATT&CK | P 83% [73%–89%]; R 83% [73%–89%]; F1 0.83 (n=10) | — | — |
| Đích được đề xuất chặn | P 100% [90%–100%]; R 100% [90%–100%]; F1 1.00 (n=10) | — | — |
| Họ mã độc đúng | 10/10 = 100% [72%–100%] | — | — |

P: precision, R: recall, trong ngoặc vuông là khoảng tin cậy 95% (Wilson), n là số ca có nhãn.
Với đích được đề xuất chặn: sai dương là chặn nhầm, sai âm là bỏ sót.


Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):

| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | Quyết định hành động | IOC do LLM diễn giải (số IOC) |
|---|---|---|---|---|---|---|---|
| wannacry-0 | 1 | 1 | 0/0 | — | — | — | — |
| redline-0 | 1 | 1 | 0/0 | — | — | — | — |
| emotet-6 | 1 | 1 | 0/0 | — | — | — | — |
| emotet-7 | 1 | 1 | 0/0 | — | — | — | — |
| emotet-8 | 1 | 1 | 0/0 | — | — | — | — |
| redline-6 | 1 | 1 | 0/0 | — | — | — | — |
| redline-7 | 1 | 1 | 0/0 | — | — | — | — |
| redline-8 | 1 | 1 | 0/0 | — | — | — | — |
| redline-9 | 1 | 1 | 0/0 | — | — | — | — |
| redline-10 | 1 | 1 | 0/0 | — | — | — | — |

### LLM một lượt

| Chỉ số | Nguồn chính | Nguồn thứ hai | Gộp hai nguồn |
|---|---|---|---|
| Nhóm tác động | P 100% [90%–100%]; R 92% [78%–97%]; F1 0.96 (n=10) | — | — |
| Kỹ thuật ATT&CK | P 83% [73%–89%]; R 83% [73%–89%]; F1 0.83 (n=10) | — | — |
| Đích được đề xuất chặn | P 100% [90%–100%]; R 100% [90%–100%]; F1 1.00 (n=10) | — | — |
| Họ mã độc đúng | 10/10 = 100% [72%–100%] | — | — |

P: precision, R: recall, trong ngoặc vuông là khoảng tin cậy 95% (Wilson), n là số ca có nhãn.
Với đích được đề xuất chặn: sai dương là chặn nhầm, sai âm là bỏ sót.


Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):

| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | Quyết định hành động | IOC do LLM diễn giải (số IOC) |
|---|---|---|---|---|---|---|---|
| wannacry-0 | 1 | 1 | 0/0 | — | — | — | — |
| redline-0 | 1 | 1 | 0/0 | — | — | — | — |
| emotet-6 | 1 | 1 | 0/0 | — | — | — | — |
| emotet-7 | 1 | 1 | 0/0 | — | — | — | — |
| emotet-8 | 1 | 1 | 0/0 | — | — | — | — |
| redline-6 | 1 | 1 | 0/0 | — | — | — | — |
| redline-7 | 1 | 1 | 0/0 | — | — | — | — |
| redline-8 | 1 | 1 | 0/0 | — | — | — | — |
| redline-9 | 1 | 1 | 0/0 | — | — | — | — |
| redline-10 | 1 | 1 | 0/0 | — | — | — | — |

Lượt hoàn tất cả hai phần LLM: 0/10. Chỉ dùng các lượt này để chấm chất lượng LLM; xem completed_stability, completed_field_stability và completed_aggregate trong JSON.

### AI Agent

| Chỉ số | Nguồn chính | Nguồn thứ hai | Gộp hai nguồn |
|---|---|---|---|
| Nhóm tác động | P 100% [90%–100%]; R 92% [78%–97%]; F1 0.96 (n=10) | — | — |
| Kỹ thuật ATT&CK | P 83% [73%–89%]; R 83% [73%–89%]; F1 0.83 (n=10) | — | — |
| Đích được đề xuất chặn | P 100% [90%–100%]; R 100% [90%–100%]; F1 1.00 (n=10) | — | — |
| Họ mã độc đúng | 10/10 = 100% [72%–100%] | — | — |

P: precision, R: recall, trong ngoặc vuông là khoảng tin cậy 95% (Wilson), n là số ca có nhãn.
Với đích được đề xuất chặn: sai dương là chặn nhầm, sai âm là bỏ sót.


Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):

| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | Quyết định hành động | IOC do LLM diễn giải (số IOC) |
|---|---|---|---|---|---|---|---|
| wannacry-0 | 1 | 1 | 0/0 | — | — | — | — |
| redline-0 | 1 | 1 | 0/0 | — | — | — | — |
| emotet-6 | 1 | 1 | 0/0 | — | — | — | — |
| emotet-7 | 1 | 1 | 0/0 | — | — | — | — |
| emotet-8 | 1 | 1 | 0/0 | — | — | — | — |
| redline-6 | 1 | 1 | 0/0 | — | — | — | — |
| redline-7 | 1 | 1 | 0/0 | — | — | — | — |
| redline-8 | 1 | 1 | 0/0 | — | — | — | — |
| redline-9 | 1 | 1 | 0/0 | — | — | — | — |
| redline-10 | 1 | 1 | 0/0 | — | — | — | — |

Lượt hoàn tất cả hai phần LLM: 6/10. Chỉ dùng các lượt này để chấm chất lượng LLM; xem completed_stability, completed_field_stability và completed_aggregate trong JSON.

Các cột theo trường là tỉ lệ trùng trung bình trên mọi cặp lượt của cùng mẫu. IOC chỉ tính những IOC mà LLM diễn giải ở ít nhất một lượt trong cặp; phần còn lại theo luật nên luôn trùng.

Các chỉ số trích xuất, tác động, ATT&CK và danh sách chặn đo phần luật dùng chung. Cần chấm thủ công phần diễn giải và đề xuất của LLM. Mẫu chưa có nhãn không có điểm chính xác. Lượt lặp cùng mẫu không phải mẫu độc lập; khoảng tin cậy chỉ mang tính mô tả.
