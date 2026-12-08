# Đối chiếu nhiều sandbox (VirusTotal)

Tạo lúc 2026-12-08T02:46:53.432174+00:00. Ca VT chạy đúng tệp của ca (được gộp): 9/10.

Tham chiếu là đồng thuận của các sandbox độc lập với Any.Run, không phải nhãn của người. **Được xác nhận**: kết luận của dự án mà ≥1 sandbox khác cũng thấy. **Độ phủ**: mục mà ≥2 sandbox khác cùng thấy và dự án cũng tìm ra. Chiều không sandbox nào khác quan sát được thì không tính. Khoảng tin cậy 95% Wilson.

| Ca | Sandbox VT | Được xác nhận | Độ phủ |
|---|---|---|---|
| wannacry-0 (khác phạm vi: VT chạy tệp con 0b0db30f2727…, không gộp) | 6: C2AE, CAPE Sandbox, Dr.Web vxCube, Rising MOVES, VirusTotal Jujubox, Zenbox | 5.6% (11/197; 3–10%) | 88.9% (8/9; 56–98%) |
| redline-0 | 7: C2AE, CAPE Sandbox, Dr.Web vxCube, SecondWrite, VMRay, VirusTotal Cuckoofork, VirusTotal Jujubox | 71.4% (5/7; 36–92%) | 21.4% (3/14; 8–48%) |
| emotet-6 | 4: C2AE, Rising MOVES, VMRay, Yomi Hunter | 62.5% (5/8; 31–86%) | — |
| emotet-7 | 8: C2AE, CAPE Sandbox, Dr.Web vxCube, Microsoft Sysinternals, Rising MOVES, VenusEye Sandbox, VirusTotal Jujubox, Zenbox | 60.0% (6/10; 31–83%) | 36.4% (4/11; 15–65%) |
| emotet-8 | 7: C2AE, CAPE Sandbox, Microsoft Sysinternals, VenusEye Sandbox, VirusTotal Jujubox, Yomi Hunter, Zenbox | 62.5% (5/8; 31–86%) | 36.4% (4/11; 15–65%) |
| redline-6 | 7: C2AE, CAPE Sandbox, Dr.Web vxCube, VirusTotal Jujubox, VirusTotal Observer, Yomi Hunter, Zenbox | 72.7% (8/11; 43–90%) | 36.4% (4/11; 15–65%) |
| redline-7 | 4: C2AE, VMRay, Yomi Hunter, Zenbox | 8.4% (25/297; 6–12%) | 69.2% (18/26; 50–84%) |
| redline-8 | 7: CAPE Sandbox, Rising MOVES, VMRay, VirusTotal Jujubox, VirusTotal Observer, Yomi Hunter, Zenbox | 36.6% (120/328; 32–42%) | 87.3% (117/134; 81–92%) |
| redline-9 | 5: CAPE Sandbox, VirusTotal Jujubox, VirusTotal Observer, Yomi Hunter, Zenbox | 73.9% (68/92; 64–82%) | 76.7% (23/30; 59–88%) |
| redline-10 | 5: CAPE Sandbox, VirusTotal Jujubox, VirusTotal Observer, Yomi Hunter, Zenbox | 52.6% (81/154; 45–60%) | 84.6% (66/78; 75–91%) |

| Chiều (gộp 9 ca cùng tệp) | Được xác nhận | Độ phủ |
|---|---|---|
| Họ mã độc | 77.8% (7/9; 45–94%) | 100.0% (3/3; 44–100%) |
| Đích mạng đáng ngờ | 82.9% (131/158; 76–88%) | 95.2% (118/124; 90–98%) |
| C2 (cấu hình hoặc nguồn tình báo) | 91.7% (11/12; 65–98%) | 100.0% (8/8; 68–100%) |
| Tệp thả ra (SHA256) | 20.1% (137/683; 17–23%) | 98.7% (78/79; 93–100%) |
| Kỹ thuật ATT&CK (mức kỹ thuật cha) | 63.0% (17/27; 44–78%) | 15.2% (12/79; 9–25%) |
| Nhóm tác động | 76.9% (20/26; 58–89%) | 90.9% (20/22; 72–98%) |
| **Chung** | **35.3% (323/915; 32–38%)** | **75.9% (239/315; 71–80%)** |
| Chung, bỏ tệp thả ra | 80.2% (186/232; 75–85%) | 68.2% (161/236; 62–74%) |

Tệp thả ra kéo tỉ lệ chung xuống vì hash của tệp tạm, bản sao hồ sơ trình duyệt và tệp nhật ký đổi theo từng lần chạy và từng môi trường: Any.Run ghi lại hàng trăm tệp như vậy mỗi ca, sandbox khác gần như không thể có cùng hash. Dòng cuối là tỉ lệ trên các chiều còn lại.
