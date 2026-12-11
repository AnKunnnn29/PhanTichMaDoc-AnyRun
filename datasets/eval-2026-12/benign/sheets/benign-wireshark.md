# Phiếu gán nhãn — benign-wireshark

- Task: https://www.virustotal.com/gui/file/e2fe24d88eb688fcddbd17072921c68b38b8b6f954b8e5c42a9b928f2012d419/behavior
- SHA256: e2fe24d88eb688fcddbd17072921c68b38b8b6f954b8e5c42a9b928f2012d419
- Tệp mẫu: Wireshark-latest-x64.exe
- Sandbox kết luận: (báo cáo không ghi); tag: detect_debug_environment
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (0)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|

## Tiến trình (11)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 3516 | Wireshark-5.0.0-x64.exe |  | "C:\Users\<USER>\Desktop\Wireshark-5.0.0-x64.exe" |
| 660 | services.exe |  | C:\Windows\system32\services.exe |
| 796 | svchost.exe |  | C:\Windows\system32\svchost.exe -k DcomLaunch -p |
| 6112 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 5520 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 5860 | svchost.exe |  | C:\Windows\System32\svchost.exe -k NetworkService -p |
| 5060 | svchost.exe |  | C:\Windows\system32\svchost.exe -k UnistackSvcGroup |
| 5636 | svchost.exe |  | C:\Windows\system32\svchost.exe -k LocalService -s W32Time |
| 5848 | lsass.exe |  | C:\Windows\system32\lsass.exe |
|  |  |  | "C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc |
|  |  |  | C:\Windows\system32\sppsvc.exe |

## Kỹ thuật ATT&CK sandbox tự báo (12)

| ID | Tên |
|---|---|
| T1033 |  |
| T1069 |  |
| T1082 |  |
| T1497 |  |
| T1012 |  |
| T1518.001 |  |
| T1518 |  |
| T1071 |  |
| T1106 |  |
| T1055 |  |
| T1574 |  |
| T1485 |  |

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
