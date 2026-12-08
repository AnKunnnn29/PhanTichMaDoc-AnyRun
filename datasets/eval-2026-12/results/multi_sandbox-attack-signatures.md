# Đối chiếu nhiều sandbox (VirusTotal)

Tạo lúc 2026-12-08T07:53:29.253814+00:00. Ca VT chạy đúng tệp của ca (được gộp): 9/10.

Tham chiếu là đồng thuận của các sandbox độc lập với Any.Run, không phải nhãn của người. **Được xác nhận**: kết luận của dự án mà ≥1 sandbox khác cũng thấy. **Độ phủ**: mục mà ≥2 sandbox khác cùng thấy và dự án cũng tìm ra. Chiều không sandbox nào khác quan sát được thì không tính. Khoảng tin cậy 95% Wilson.

| Ca | Sandbox VT | Được xác nhận | Độ phủ |
|---|---|---|---|
| wannacry-0 (khác phạm vi: VT chạy tệp con 0b0db30f2727…, không gộp) | 6: C2AE, CAPE Sandbox, Dr.Web vxCube, Rising MOVES, VirusTotal Jujubox, Zenbox | 6.0% (12/200; 4–10%) | 88.9% (8/9; 56–98%) |
| redline-0 | 7: C2AE, CAPE Sandbox, Dr.Web vxCube, SecondWrite, VMRay, VirusTotal Cuckoofork, VirusTotal Jujubox | 70.0% (7/10; 40–89%) | 35.7% (5/14; 16–61%) |
| emotet-6 | 4: C2AE, Rising MOVES, VMRay, Yomi Hunter | 45.5% (5/11; 21–72%) | — |
| emotet-7 | 8: C2AE, CAPE Sandbox, Dr.Web vxCube, Microsoft Sysinternals, Rising MOVES, VenusEye Sandbox, VirusTotal Jujubox, Zenbox | 46.2% (6/13; 23–71%) | 36.4% (4/11; 15–65%) |
| emotet-8 | 7: C2AE, CAPE Sandbox, Microsoft Sysinternals, VenusEye Sandbox, VirusTotal Jujubox, Yomi Hunter, Zenbox | 62.5% (5/8; 31–86%) | 36.4% (4/11; 15–65%) |
| redline-6 | 7: C2AE, CAPE Sandbox, Dr.Web vxCube, VirusTotal Jujubox, VirusTotal Observer, Yomi Hunter, Zenbox | 61.5% (8/13; 36–82%) | 36.4% (4/11; 15–65%) |
| redline-7 | 4: C2AE, VMRay, Yomi Hunter, Zenbox | 9.6% (29/303; 7–13%) | 76.9% (20/26; 58–89%) |
| redline-8 | 7: CAPE Sandbox, Rising MOVES, VMRay, VirusTotal Jujubox, VirusTotal Observer, Yomi Hunter, Zenbox | 36.9% (123/333; 32–42%) | 89.6% (120/134; 83–94%) |
| redline-9 | 5: CAPE Sandbox, VirusTotal Jujubox, VirusTotal Observer, Yomi Hunter, Zenbox | 72.4% (71/98; 63–80%) | 86.7% (26/30; 70–95%) |
| redline-10 | 5: CAPE Sandbox, VirusTotal Jujubox, VirusTotal Observer, Yomi Hunter, Zenbox | 53.7% (87/162; 46–61%) | 91.0% (71/78; 83–96%) |

| Chiều (gộp 9 ca cùng tệp) | Được xác nhận | Độ phủ |
|---|---|---|
| Họ mã độc | 77.8% (7/9; 45–94%) | 100.0% (3/3; 44–100%) |
| Đích mạng đáng ngờ | 82.9% (131/158; 76–88%) | 95.2% (118/124; 90–98%) |
| C2 (cấu hình hoặc nguồn tình báo) | 91.7% (11/12; 65–98%) | 100.0% (8/8; 68–100%) |
| Tệp thả ra (SHA256) | 20.1% (137/683; 17–23%) | 98.7% (78/79; 93–100%) |
| Kỹ thuật ATT&CK (mức kỹ thuật cha) | 55.6% (35/63; 43–67%) | 34.2% (27/79; 25–45%) |
| Nhóm tác động | 76.9% (20/26; 58–89%) | 90.9% (20/22; 72–98%) |
| **Chung** | **35.9% (341/951; 33–39%)** | **80.6% (254/315; 76–85%)** |
| Chung, bỏ tệp thả ra | 76.1% (204/268; 71–81%) | 74.6% (176/236; 69–80%) |

Tệp thả ra kéo tỉ lệ chung xuống vì hash của tệp tạm, bản sao hồ sơ trình duyệt và tệp nhật ký đổi theo từng lần chạy và từng môi trường: Any.Run ghi lại hàng trăm tệp như vậy mỗi ca, sandbox khác gần như không thể có cùng hash. Dòng cuối là tỉ lệ trên các chiều còn lại.
