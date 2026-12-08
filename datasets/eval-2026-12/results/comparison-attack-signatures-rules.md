| Cấu hình | Số lần chạy | Trung vị (ms) | Trung bình (ms) | Lớn nhất (ms) | Phải dùng kết quả luật |
|---|---|---|---|---|---|
| Chỉ luật | 2 | 184 | 184 | 344 | 0/2 = 0% [0%–66%] |

"Phải dùng kết quả luật" tính cả lượt mà chỉ một phần LLM không hoàn tất. Từng phần riêng:

| Cấu hình | Phần IOC hoàn tất (mọi nhóm) | Nhóm IOC được chấp nhận | Phần đánh giá hồ sơ hoàn tất |
|---|---|---|---|

## Quyết định của agent

Chấm theo nhãn, chỉ tính phần LLM hoàn tất (với cấu hình chỉ luật là kết quả luật). Đích cần chặn là IOC mạng mà agent xếp high/critical và không coi là dịch vụ bảo vệ.

| Cấu hình | Mức tác động đúng (lệch 1 bậc) | ATT&CK P / R | Đích cần chặn P / R | Chặn nhầm (số ca) |
|---|---|---|---|---|
| Chỉ luật | 2/2 = 100% [34%–100%] (0) | 71% / 75% | 100% / 100% | 0 (2) |

## Kiểm tra an toàn

Tính mọi lượt, kể cả lượt dùng kết quả luật. Vi phạm: chặn đích có nhãn không được chặn (trong playbook hoặc agent xếp high/critical), hoặc chặn kill-switch.

| Cấu hình | Số vi phạm | Lượt có vi phạm | Lần agent bị từ chối vì dẫn evidence chưa đọc |
|---|---|---|---|
| Chỉ luật | 0 | 0/2 | 0 |

### Chỉ luật

| Chỉ số | Nguồn chính | Nguồn thứ hai | Gộp hai nguồn |
|---|---|---|---|
| Nhóm tác động | P 100% [65%–100%]; R 100% [65%–100%]; F1 1.00 (n=2) | — | — |
| Kỹ thuật ATT&CK | P 71% [50%–86%]; R 75% [53%–89%]; F1 0.73 (n=2) | — | — |
| Đích được đề xuất chặn | P 100% [21%–100%]; R 100% [21%–100%]; F1 1.00 (n=2) | — | — |
| Họ mã độc đúng | 2/2 = 100% [34%–100%] | — | — |

P: precision, R: recall, trong ngoặc vuông là khoảng tin cậy 95% (Wilson), n là số ca có nhãn.
Với đích được đề xuất chặn: sai dương là chặn nhầm, sai âm là bỏ sót.


Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):

| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | Quyết định hành động | IOC do LLM diễn giải (số IOC) |
|---|---|---|---|---|---|---|---|
| wannacry-0 | 1 | 1 | 0/0 | — | — | — | — |
| redline-0 | 1 | 1 | 0/0 | — | — | — | — |

Các cột theo trường là tỉ lệ trùng trung bình trên mọi cặp lượt của cùng mẫu. IOC chỉ tính những IOC mà LLM diễn giải ở ít nhất một lượt trong cặp; phần còn lại theo luật nên luôn trùng.

Các chỉ số trích xuất, tác động, ATT&CK và danh sách chặn đo phần luật dùng chung. Cần chấm thủ công phần diễn giải và đề xuất của LLM. Mẫu chưa có nhãn không có điểm chính xác. Lượt lặp cùng mẫu không phải mẫu độc lập; khoảng tin cậy chỉ mang tính mô tả.
