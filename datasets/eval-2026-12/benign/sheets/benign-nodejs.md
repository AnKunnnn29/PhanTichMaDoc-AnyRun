# Phiếu gán nhãn — benign-nodejs

- Task: https://www.virustotal.com/gui/file/ae552acceba3ea52df6bfd8be366d25acda0e50f18eebedb3e391dd374bafae7/behavior
- SHA256: ae552acceba3ea52df6bfd8be366d25acda0e50f18eebedb3e391dd374bafae7
- Tệp mẫu: node-v22.24.0-x64 (1).msi
- Sandbox kết luận: (báo cáo không ghi); tag: checks_usb_bus
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (0)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|

## Tiến trình (3)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 1716 | msiexec.exe |  | "C:\Windows\System32\msiexec.exe" /i "C:\Users\user\Desktop\node-v22.24.0-x64.msi" |
| 6000 | msiexec.exe |  | C:\Windows\System32\msiexec.exe C:\Windows\system32\msiexec.exe /V |
| 2168 | msiexec.exe |  | C:\Windows\System32\msiexec.exe C:\Windows\System32\MsiExec.exe -Embedding CBCCDAA5A94F1BBA3D647F37BF39B1BA C |

## Kỹ thuật ATT&CK sandbox tự báo (4)

| ID | Tên |
|---|---|
| T1112 |  |
| T1120 |  |
| T1082 |  |
| T1091 |  |

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
