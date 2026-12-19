# Danh sách rà soát trước khi nộp

## A. Số liệu bên ngoài cần tự mở nguồn kiểm chứng (mục Mở đầu, "Tính cấp thiết")
Các số này do công cụ tra cứu thấy trên trang nguồn; chưa đọc bản PDF đầy đủ nên chưa có số trang.
- [ ] IBM/Ponemon 2026: chi phí trung bình 4,99 triệu USD; AI và tự động hóa tiết kiệm khoảng 1,93 triệu USD. https://www.ibm.com/reports/data-breach
- [ ] Verizon DBIR 2026: ransomware có mặt trong 48% vụ xâm phạm. Bản đầy đủ của báo cáo cần đăng ký, nên hãy đối chiếu lại với trang của Verizon. https://www.verizon.com/business/resources/reports/dbir/
- [ ] CISA, 12/05/2017: "hơn 150 quốc gia". Trang không hiển thị mã TA17-132A; mã này có sẵn trong tài liệu tham khảo cũ, hãy xác nhận lại.
- [ ] Cơ quan Kiểm toán Quốc gia Anh (NAO), 27/10/2017: 81/236 trust, 6.912 cuộc hẹn hủy, ước tính trên 19.000. https://www.nao.org.uk/reports/investigation-wannacry-cyber-attack-and-the-nhs/
- [ ] Vectra AI 2023: 4.484 cảnh báo/ngày, 67% không xử lý được. Đây là khảo sát của nhà cung cấp (đã ghi rõ trong bài).

Đã bỏ vì chưa xác minh được trên trang nguồn: thời gian phát hiện và ngăn chặn 247 ngày của IBM 2026; mức giảm 65 ngày; các tỉ lệ về "yếu tố con người" của Verizon; số nạn nhân WannaCry theo Europol (chỉ có qua báo chí).

## B. Số liệu thực nghiệm
- [x] Đã đối chiếu Chương 4 với data/experiment_2026-12.json, docs/EXPERIMENT_2026-12.md và datasets/eval-2026-12/results/multi_sandbox.md: khớp, không lệch số.
- [x] Đã bổ sung kết quả sau khi thêm ánh xạ chữ ký ATT&CK (độ phủ 15,2% lên 34,2%), kèm lưu ý đo lại trên cùng dữ liệu.
- [x] Chạy lại bộ kiểm thử ngày 19/12/2026: 641 ca đạt, độ phủ 84%.
- [ ] Bảng 7 (13/16 bước, 56 evidence) khác ảnh chụp trong repo (14/16, 55): hai lần chạy khác nhau, chọn một và ghi rõ nếu thêm ảnh.

## C. Hình thức và thủ tục
- [ ] Ký phiếu và đề cương; điền ngày, tên GVPB, email, điện thoại trong NOP_DIA_CD\HUONG_DAN.txt.
- [ ] Đọc lại Lời cảm ơn, Tóm tắt, Chương 2 và mục 3.1 (do công cụ viết, cần người đọc lại).
- [ ] Hỏi thầy: xếp tài liệu tham khảo theo chữ cái hay theo thứ tự xuất hiện; có cần Lời nói đầu và bìa đĩa CD không.
- [ ] Mở file Word, cập nhật mục lục (Ctrl+A, F9) và kiểm tra lại số trang sau khi sửa.
- [ ] Dò chính tả toàn bài, thống nhất cách viết thuật ngữ (sandbox, playbook, evidence...).
- [ ] In thử một bản để kiểm tra lề (2/2/3/2 cm) và hình bị cắt.
