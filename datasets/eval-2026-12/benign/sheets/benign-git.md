# Phiếu gán nhãn — benign-git

- Task: https://www.virustotal.com/gui/file/4666c08263a3d9e2b2631cc27a4b4b4fac67ce9815470b8fe10219dc09bd8b1f/behavior
- SHA256: 4666c08263a3d9e2b2631cc27a4b4b4fac67ce9815470b8fe10219dc09bd8b1f
- Tệp mẫu: Git-2.56.1.2-64-bit.exe
- Sandbox kết luận: (báo cáo không ghi); tag: detect_debug_environment, obfuscated
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (0)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|

## Tiến trình (28)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 1064 | Git-2.56.1.2-64-bit.exe |  | "C:\Users\<USER>\Desktop\Git-2.56.1.2-64-bit.exe" |
| 6080 | Git-2.56.1.2-64-bit.tmp |  | "C:\Users\<USER>\AppData\Local\Temp\is-QO1EIDVTRH.tmp\Git-2.56.1.2-64-bit.tmp" /SL5="$30032,73226414,1394176,C:\Users\<USER>\Desktop\Git-2.56.1.2-64-bit.exe" |
| 3516 | cmd.exe |  | "C:\Windows\system32\cmd.exe" /d /c net session >"C:\Users\<USER>\AppData\Local\Temp\is-98T0TDID1P.tmp\net-session.txt" |
| 5772 | cmd.exe |  | "C:\Windows\system32\cmd.exe" /d /c mklink /d "C:\Users\<USER>\AppData\Local\Temp\is-98T0TDID1P.tmp\symbolic link" "C:\Users\<USER>\AppData\Local\Temp\is-98T0T… |
| 844 | Git-2.56.1.2-64-bit.tmp |  | "C:\Users\<USER>\AppData\Local\Temp\is-ZOTPUBQHM8.tmp\Git-2.56.1.2-64-bit.tmp" /SL5="$40048,73226414,1394176,C:\Users\<USER>\Desktop\Git-2.56.1.2-64-bit.exe" /… |
| 660 | services.exe |  | C:\Windows\system32\services.exe |
| 3512 | svchost.exe |  | C:\Windows\system32\svchost.exe -k netsvcs -p -s Winmgmt |
| 796 | svchost.exe |  | C:\Windows\system32\svchost.exe -k DcomLaunch -p |
| 5500 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 1328 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 5336 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{53362C64-A296-4F2D-A2F8-FD984D08340B} |
| 5888 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 196 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{53362C64-A296-4F2D-A2F8-FD984D08340B} |
| 5368 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{53362C64-A296-4F2D-A2F8-FD984D08340B} |
| 5976 | wmiprvse.exe |  | C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding |
| 3692 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 5324 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 5920 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 2488 | svchost.exe |  | C:\Windows\System32\svchost.exe -k NetworkService -p |
| 3948 | svchost.exe |  | C:\Windows\system32\svchost.exe -k UnistackSvcGroup |
| 2080 | svchost.exe |  | C:\Windows\system32\svchost.exe -k LocalService -s W32Time |
| 1252 | svchost.exe |  | C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s WdiSystemHost |
| 2184 | lsass.exe |  | C:\Windows\system32\lsass.exe |
|  |  |  | C:\Users\<USER>\Desktop\Git-2.56.1.2-64-bit.exe /SPAWNWND=$2004C /FIRSTWND=$30032 |
|  |  |  | C:\Windows\winsxs\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.19041.1220_none_7e21bc567c7ed16b\TiWorker.exe -Embedding |
|  |  |  | "C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc |
|  |  |  | C:\Windows\system32\sppsvc.exe |
|  |  |  | C:\Windows\servicing\TrustedInstaller.exe |

## Kỹ thuật ATT&CK sandbox tự báo (16)

| ID | Tên |
|---|---|
| T1033 |  |
| T1069 |  |
| T1082 |  |
| T1497 |  |
| T1129 |  |
| T1106 |  |
| T1553.002 |  |
| T1202 |  |
| T1036 |  |
| T1055 |  |
| T1574 |  |
| T1027 |  |
| T1553 |  |
| T1027.002 |  |
| T1071 |  |
| T1485 |  |

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
