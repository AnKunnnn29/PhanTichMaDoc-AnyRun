# Đối chiếu nhiều sandbox (VirusTotal)

Tạo lúc 2026-12-08T02:15:28.483368+00:00. Ca VT chạy đúng tệp của ca (được gộp): 1/2.

Tham chiếu là đồng thuận của các sandbox độc lập với Any.Run, không phải nhãn của người. **Được xác nhận**: kết luận của dự án mà ≥1 sandbox khác cũng thấy. **Độ phủ**: mục mà ≥2 sandbox khác cùng thấy và dự án cũng tìm ra. Chiều không sandbox nào khác quan sát được thì không tính. Khoảng tin cậy 95% Wilson.

| Ca | Sandbox VT | Được xác nhận | Độ phủ |
|---|---|---|---|
| wannacry-0 (khác phạm vi: VT chạy tệp con 0b0db30f2727…, không gộp) | 6: C2AE, CAPE Sandbox, Dr.Web vxCube, Rising MOVES, VirusTotal Jujubox, Zenbox | 5.6% (11/197; 3–10%) | 88.9% (8/9; 56–98%) |
| redline-0 | 7: C2AE, CAPE Sandbox, Dr.Web vxCube, SecondWrite, VMRay, VirusTotal Cuckoofork, VirusTotal Jujubox | 71.4% (5/7; 36–92%) | 21.4% (3/14; 8–48%) |

| Chiều (gộp 1 ca cùng tệp) | Được xác nhận | Độ phủ |
|---|---|---|
| Họ mã độc | 100.0% (1/1; 21–100%) | — |
| Đích mạng đáng ngờ | 50.0% (1/2; 10–90%) | 20.0% (1/5; 4–62%) |
| C2 (cấu hình hoặc nguồn tình báo) | — | — |
| Tệp thả ra (SHA256) | — | — |
| Kỹ thuật ATT&CK (mức kỹ thuật cha) | 100.0% (2/2; 34–100%) | 12.5% (1/8; 2–47%) |
| Nhóm tác động | 50.0% (1/2; 10–90%) | 100.0% (1/1; 21–100%) |
| **Chung** | **71.4% (5/7; 36–92%)** | **21.4% (3/14; 8–48%)** |
