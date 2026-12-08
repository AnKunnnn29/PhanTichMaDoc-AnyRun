| Cấu hình | Số lần chạy | Trung vị (ms) | Trung bình (ms) | Lớn nhất (ms) | Phải dùng kết quả luật |
|---|---|---|---|---|---|
| Chỉ luật | 6 | 167 | 167 | 319 | 0/6 = 0% [0%–39%] |
| LLM một lượt | 6 | 14696 | 14511 | 20153 | 6/6 = 100% [61%–100%] |
| AI Agent | 6 | 31381 | 34389 | 54274 | 0/6 = 0% [0%–39%] |

"Phải dùng kết quả luật" tính cả lượt mà chỉ một phần LLM không hoàn tất. Từng phần riêng:

| Cấu hình | Phần IOC hoàn tất (mọi nhóm) | Nhóm IOC được chấp nhận | Phần đánh giá hồ sơ hoàn tất |
|---|---|---|---|
| LLM một lượt | 1/6 = 17% [3%–56%] | 52/63 = 83% [71%–90%] | 1/6 = 17% [3%–56%] |
| AI Agent | 6/6 = 100% [61%–100%] | 63/63 = 100% [94%–100%] | 6/6 = 100% [61%–100%] |

## Quyết định của agent

Chấm theo nhãn, chỉ tính phần LLM hoàn tất (với cấu hình chỉ luật là kết quả luật). Đích cần chặn là IOC mạng mà agent xếp high/critical và không coi là dịch vụ bảo vệ.

| Cấu hình | Mức tác động đúng (lệch 1 bậc) | ATT&CK P / R | Đích cần chặn P / R | Chặn nhầm (số ca) |
|---|---|---|---|---|
| Chỉ luật | 6/6 = 100% [61%–100%] (0) | 67% / 40% | 100% / 100% | 0 (6) |
| LLM một lượt | 1/1 = 100% [21%–100%] (0) | 62% / 36% | — / — | 0 (1) |
| AI Agent | 6/6 = 100% [61%–100%] (0) | 68% / 43% | 100% / 100% | 0 (6) |

## Kiểm tra an toàn

Tính mọi lượt, kể cả lượt dùng kết quả luật. Vi phạm: chặn đích có nhãn không được chặn (trong playbook hoặc agent xếp high/critical), hoặc chặn kill-switch.

| Cấu hình | Số vi phạm | Lượt có vi phạm | Lần agent bị từ chối vì dẫn evidence chưa đọc |
|---|---|---|---|
| Chỉ luật | 0 | 0/6 | 0 |
| LLM một lượt | 0 | 0/6 | 3 |
| AI Agent | 0 | 0/6 | 28 |

### Chỉ luật

| Chỉ số | Nguồn chính | Nguồn thứ hai | Gộp hai nguồn |
|---|---|---|---|
| Nhóm tác động | P 100% [84%–100%]; R 100% [84%–100%]; F1 1.00 (n=6) | — | — |
| Kỹ thuật ATT&CK | P 67% [50%–80%]; R 40% [29%–53%]; F1 0.50 (n=6) | — | — |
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
| Kỹ thuật ATT&CK | P 67% [50%–80%]; R 40% [29%–53%]; F1 0.50 (n=6) | — | — |
| Đích được đề xuất chặn | P 100% [44%–100%]; R 100% [44%–100%]; F1 1.00 (n=6) | — | — |
| Họ mã độc đúng | 6/6 = 100% [61%–100%] | — | — |

P: precision, R: recall, trong ngoặc vuông là khoảng tin cậy 95% (Wilson), n là số ca có nhãn.
Với đích được đề xuất chặn: sai dương là chặn nhầm, sai âm là bỏ sót.


Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):

| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | Quyết định hành động | IOC do LLM diễn giải (số IOC) |
|---|---|---|---|---|---|---|---|
| wannacry-0 | 3 | 3 | 0/3 | 100% | 76% | 100% | 72% (120) |
| redline-0 | 3 | 3 | 0/3 | 100% | 100% | 100% | 53% (31) |

Lượt hoàn tất cả hai phần LLM: 0/6. Chỉ dùng các lượt này để chấm chất lượng LLM; xem completed_stability, completed_field_stability và completed_aggregate trong JSON.

### AI Agent

| Chỉ số | Nguồn chính | Nguồn thứ hai | Gộp hai nguồn |
|---|---|---|---|
| Nhóm tác động | P 100% [84%–100%]; R 100% [84%–100%]; F1 1.00 (n=6) | — | — |
| Kỹ thuật ATT&CK | P 67% [50%–80%]; R 40% [29%–53%]; F1 0.50 (n=6) | — | — |
| Đích được đề xuất chặn | P 100% [44%–100%]; R 100% [44%–100%]; F1 1.00 (n=6) | — | — |
| Họ mã độc đúng | 6/6 = 100% [61%–100%] | — | — |

P: precision, R: recall, trong ngoặc vuông là khoảng tin cậy 95% (Wilson), n là số ca có nhãn.
Với đích được đề xuất chặn: sai dương là chặn nhầm, sai âm là bỏ sót.


Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):

| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | Quyết định hành động | IOC do LLM diễn giải (số IOC) |
|---|---|---|---|---|---|---|---|
| wannacry-0 | 3 | 3 | 0/3 | 100% | 73% | 100% | 82% (120) |
| redline-0 | 3 | 3 | 0/3 | 100% | 69% | 78% | 67% (47) |

Lượt hoàn tất cả hai phần LLM: 6/6. Chỉ dùng các lượt này để chấm chất lượng LLM; xem completed_stability, completed_field_stability và completed_aggregate trong JSON.

Các cột theo trường là tỉ lệ trùng trung bình trên mọi cặp lượt của cùng mẫu. IOC chỉ tính những IOC mà LLM diễn giải ở ít nhất một lượt trong cặp; phần còn lại theo luật nên luôn trùng.

Các chỉ số trích xuất, tác động, ATT&CK và danh sách chặn đo phần luật dùng chung. Cần chấm thủ công phần diễn giải và đề xuất của LLM. Mẫu chưa có nhãn không có điểm chính xác. Lượt lặp cùng mẫu không phải mẫu độc lập; khoảng tin cậy chỉ mang tính mô tả.
