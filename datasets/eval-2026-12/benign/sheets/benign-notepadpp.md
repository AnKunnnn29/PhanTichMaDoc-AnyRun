# Phiếu gán nhãn — benign-notepadpp

- Task: https://www.virustotal.com/gui/file/ce3267f5c4e7e42f847e00f4b20234da6150647203033cdde34a69593efc3152/behavior
- SHA256: ce3267f5c4e7e42f847e00f4b20234da6150647203033cdde34a69593efc3152
- Tệp mẫu: npp.8.9.9.1.Installer.x64.exe
- Sandbox kết luận: (báo cáo không ghi); tag: (không có)
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (15)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| domain | atm.teams.mira.tm.svc.cloud.microsoft |  |  |  |
| domain | assets.msn.com |  |  |  |
| ip | 52.123.250.40 |  |  | trả lời DNS của atm.teams.mira.tm.svc.cloud.microsoft |
| ip | 52.123.250.41 |  |  | trả lời DNS của atm.teams.mira.tm.svc.cloud.microsoft |
| ip | 52.123.250.30 |  |  | trả lời DNS của atm.teams.mira.tm.svc.cloud.microsoft |
| ip | 52.123.250.53 |  |  | trả lời DNS của atm.teams.mira.tm.svc.cloud.microsoft |
| ip | 52.123.250.46 |  |  | trả lời DNS của atm.teams.mira.tm.svc.cloud.microsoft |
| ip | 52.123.250.36 |  |  | trả lời DNS của atm.teams.mira.tm.svc.cloud.microsoft |
| ip | 52.123.250.24 |  |  | trả lời DNS của atm.teams.mira.tm.svc.cloud.microsoft |
| ip | 52.123.250.55 |  |  | trả lời DNS của atm.teams.mira.tm.svc.cloud.microsoft |
| ip | 23.220.161.25 |  |  | trả lời DNS của assets.msn.com |
| ip | 23.220.161.28 |  |  | trả lời DNS của assets.msn.com |
| ip | 23.220.161.13 |  |  | trả lời DNS của assets.msn.com |
| ip | 23.220.161.21 |  |  | trả lời DNS của assets.msn.com |
| ip | 23.220.161.11 |  |  | trả lời DNS của assets.msn.com |

## Tiến trình (1)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 808 | npp.8.9.9.1.Installer.x64.exe |  | "C:\Users\user\Desktop\npp.8.9.9.1.Installer.x64.exe" |

## Kỹ thuật ATT&CK sandbox tự báo (1)

| ID | Tên |
|---|---|
| T1083 |  |

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
