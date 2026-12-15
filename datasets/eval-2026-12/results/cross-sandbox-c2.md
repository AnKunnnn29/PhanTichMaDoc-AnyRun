# C2 trong báo cáo không có chỉ báo của Any.Run

Tạo lúc 2026-12-15T03:41:17.336468+00:00. Chạy cấu hình chỉ luật trên 54 báo cáo sandbox VirusTotal của 9 ca mã độc (29 báo cáo có kết luận độc hại) và 41 báo cáo của 11 mẫu lành tính. C2 đã gán nhãn chỉ được tính khi địa chỉ có trong lưu lượng của chính báo cáo đó.

| | Trước | Sau |
|---|---|---|
| C2 gán nhãn được chặn (sau xác minh) | 0.0% (0/63; 0–6%) | 44.4% (28/63; 33–57%) |
| Địa chỉ bị chặn trong báo cáo lành tính | 0 | 0 |

Địa chỉ ngoài nhãn bị chặn sau khi sửa: emotet-7 · Zenbox · 200.113.106.18, emotet-8 · CAPE Sandbox · 173.194.195.94.

| Ca | Sandbox | Kết luận | C2 trong lưu lượng | Chặn trước | Chặn sau | Ngoài nhãn |
|---|---|---|---|---|---|---|
| emotet-6 | C2AE | 2 | 0 | 0 | 0 | — |
| emotet-6 | Rising MOVES | 0 | 0 | 0 | 0 | — |
| emotet-6 | VMRay | 2 | 0 | 0 | 0 | — |
| emotet-6 | Yomi Hunter | 2 | 0 | 0 | 0 | — |
| emotet-7 | C2AE | 2 | 0 | 0 | 0 | — |
| emotet-7 | CAPE Sandbox | 2 | 1 | 0 | 1 | — |
| emotet-7 | Dr.Web vxCube | 2 | 1 | 0 | 1 | — |
| emotet-7 | Microsoft Sysinternals | 0 | 1 | 0 | 0 | — |
| emotet-7 | Rising MOVES | 0 | 1 | 0 | 0 | — |
| emotet-7 | VenusEye Sandbox | 0 | 2 | 0 | 0 | — |
| emotet-7 | VirusTotal Jujubox | 0 | 0 | 0 | 0 | — |
| emotet-7 | Zenbox | 2 | 4 | 0 | 4 | 200.113.106.18 |
| emotet-8 | C2AE | 2 | 0 | 0 | 0 | — |
| emotet-8 | CAPE Sandbox | 2 | 0 | 0 | 0 | 173.194.195.94 |
| emotet-8 | Microsoft Sysinternals | 0 | 0 | 0 | 0 | — |
| emotet-8 | VenusEye Sandbox | 0 | 2 | 0 | 0 | — |
| emotet-8 | VirusTotal Jujubox | 0 | 3 | 0 | 0 | — |
| emotet-8 | Yomi Hunter | 2 | 0 | 0 | 0 | — |
| emotet-8 | Zenbox | 2 | 4 | 0 | 4 | — |
| redline-0 | C2AE | 2 | 1 | 0 | 1 | — |
| redline-0 | CAPE Sandbox | 0 | 0 | 0 | 0 | — |
| redline-0 | Dr.Web vxCube | 2 | 1 | 0 | 1 | — |
| redline-0 | SecondWrite | 0 | 1 | 0 | 0 | — |
| redline-0 | VMRay | 2 | 1 | 0 | 1 | — |
| redline-0 | VirusTotal Cuckoofork | 0 | 0 | 0 | 0 | — |
| redline-0 | VirusTotal Jujubox | 0 | 1 | 0 | 0 | — |
| redline-10 | CAPE Sandbox | 0 | 3 | 0 | 0 | — |
| redline-10 | VirusTotal Jujubox | 0 | 2 | 0 | 0 | — |
| redline-10 | VirusTotal Observer | 0 | 2 | 0 | 0 | — |
| redline-10 | Yomi Hunter | 2 | 0 | 0 | 0 | — |
| redline-10 | Zenbox | 2 | 2 | 0 | 2 | — |
| redline-6 | C2AE | 2 | 0 | 0 | 0 | — |
| redline-6 | CAPE Sandbox | 2 | 0 | 0 | 0 | — |
| redline-6 | Dr.Web vxCube | 2 | 0 | 0 | 0 | — |
| redline-6 | VirusTotal Jujubox | 0 | 0 | 0 | 0 | — |
| redline-6 | VirusTotal Observer | 0 | 0 | 0 | 0 | — |
| redline-6 | Yomi Hunter | 2 | 1 | 0 | 1 | — |
| redline-6 | Zenbox | 0 | 0 | 0 | 0 | — |
| redline-7 | C2AE | 2 | 0 | 0 | 0 | — |
| redline-7 | VMRay | 2 | 1 | 0 | 1 | — |
| redline-7 | Yomi Hunter | 2 | 2 | 0 | 2 | — |
| redline-7 | Zenbox | 2 | 1 | 0 | 1 | — |
| redline-8 | CAPE Sandbox | 0 | 3 | 0 | 0 | — |
| redline-8 | Rising MOVES | 0 | 1 | 0 | 0 | — |
| redline-8 | VMRay | 2 | 2 | 0 | 2 | — |
| redline-8 | VirusTotal Jujubox | 0 | 3 | 0 | 0 | — |
| redline-8 | VirusTotal Observer | 0 | 3 | 0 | 0 | — |
| redline-8 | Yomi Hunter | 2 | 2 | 0 | 2 | — |
| redline-8 | Zenbox | 2 | 3 | 0 | 3 | — |
| redline-9 | CAPE Sandbox | 0 | 2 | 0 | 0 | — |
| redline-9 | VirusTotal Jujubox | 0 | 2 | 0 | 0 | — |
| redline-9 | VirusTotal Observer | 0 | 2 | 0 | 0 | — |
| redline-9 | Yomi Hunter | 2 | 2 | 0 | 1 | — |
| redline-9 | Zenbox | 2 | 0 | 0 | 0 | — |
