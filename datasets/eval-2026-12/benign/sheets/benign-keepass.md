# Phiếu gán nhãn — benign-keepass

- Task: https://www.virustotal.com/gui/file/84cd9829fc4dbb04320db69d7bc78dbe29a70142c16b474d4acd7463dc45409e/behavior
- SHA256: 84cd9829fc4dbb04320db69d7bc78dbe29a70142c16b474d4acd7463dc45409e
- Tệp mẫu: KeePass-2.62-Setup.exe
- Sandbox kết luận: (báo cáo không ghi); tag: self_delete, obfuscated, checks_network_adapters
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (3)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 92.205.250.36 |  |  | cổng 443, trả lời DNS của www.dominik-reichl.de |
| url | https://www.dominik-reichl.de/update/version2x.txt.gz |  |  |  |
| domain | www.dominik-reichl.de |  |  |  |

## Tiến trình (13)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 4176 | KeePass-2.62-Setup.exe |  | "C:\Users\<USER>\Desktop\KeePass-2.62-Setup.exe" |
| 5980 | KeePass-2.62-Setup.tmp |  | "C:\Users\<USER>\AppData\Local\Temp\is-EYRFZL4PHG.tmp\KeePass-2.62-Setup.tmp" /SL5="$3002E,3319879,842752,C:\Users\<USER>\Desktop\KeePass-2.62-Setup.exe" |
| 1096 | KeePass.exe |  | "C:\Program Files\KeePass Password Safe 2\KeePass.exe" |
| 660 | services.exe |  | C:\Windows\system32\services.exe |
| 800 | svchost.exe |  | C:\Windows\system32\svchost.exe -k DcomLaunch -p |
| 1760 | svchost.exe |  | C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s WdiSystemHost |
| 3660 | svchost.exe |  | C:\Windows\System32\svchost.exe -k NetworkService -p |
| 1628 | svchost.exe |  | C:\Windows\system32\svchost.exe -k UnistackSvcGroup |
| 5800 | svchost.exe |  | C:\Windows\system32\svchost.exe -k LocalService -s W32Time |
| 4336 | lsass.exe |  | C:\Windows\system32\lsass.exe |
|  |  |  | C:\Users\<USER>\Desktop\KeePass-2.62-Setup.exe /SPAWNWND=$4018A /FIRSTWND=$3002E |
|  |  |  | "C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc |
|  |  |  | C:\Windows\system32\sppsvc.exe |

## Kỹ thuật ATT&CK sandbox tự báo (17)

| ID | Tên |
|---|---|
| T1033 |  |
| T1082 |  |
| T1497 |  |
| T1129 |  |
| T1539 |  |
| T1553.002 |  |
| T1202 |  |
| T1562 |  |
| T1036 |  |
| T1055 |  |
| T1070 |  |
| T1562.001 |  |
| T1574 |  |
| T1027 |  |
| T1553 |  |
| T1027.002 |  |
| T1071 |  |

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
