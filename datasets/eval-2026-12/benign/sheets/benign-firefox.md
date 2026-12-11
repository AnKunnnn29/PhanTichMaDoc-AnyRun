# Phiếu gán nhãn — benign-firefox

- Task: https://www.virustotal.com/gui/file/d39a510cb4c0053ff75619cd7ef2a26e6eb7cea7f3b0ba1dcc441d2002431990/behavior
- SHA256: d39a510cb4c0053ff75619cd7ef2a26e6eb7cea7f3b0ba1dcc441d2002431990
- Tệp mẫu: 7zS.sfx.exe
- Sandbox kết luận: (báo cáo không ghi); tag: detect_debug_environment
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (0)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|

## Tiến trình (16)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 5780 | Firefox_Setup_162.0.win64.en-US.exe |  | "C:\Users\<USER>\Desktop\Firefox_Setup_162.0.win64.en-US.exe" |
| 5576 | setup.exe |  | .\setup.exe |
| 668 | services.exe |  | C:\Windows\system32\services.exe |
| 804 | svchost.exe |  | C:\Windows\system32\svchost.exe -k DcomLaunch -p |
| 5096 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 5964 | wmiprvse.exe |  | C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding |
| 2404 | svchost.exe |  | C:\Windows\system32\svchost.exe -k netsvcs -p -s Winmgmt |
| 5240 | svchost.exe |  | C:\Windows\System32\svchost.exe -k netsvcs -p |
| 3380 | svchost.exe |  | C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s WdiSystemHost |
| 544 | svchost.exe |  | C:\Windows\System32\svchost.exe -k NetworkService -p |
| 4876 | svchost.exe |  | C:\Windows\system32\svchost.exe -k UnistackSvcGroup |
| 2780 | svchost.exe |  | C:\Windows\system32\svchost.exe -k LocalService -s W32Time |
| 6076 | lsass.exe |  | C:\Windows\system32\lsass.exe |
|  |  |  | C:\Users\<USER>\AppData\Local\Temp\7zS496D4041\setup.exe /UAC:250172 /NCRC |
|  |  |  | "C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc |
|  |  |  | C:\Windows\system32\sppsvc.exe |

## Kỹ thuật ATT&CK sandbox tự báo (9)

| ID | Tên |
|---|---|
| T1033 |  |
| T1069 |  |
| T1082 |  |
| T1497 |  |
| T1055 |  |
| T1574 |  |
| T1071 |  |
| T1106 |  |
| T1485 |  |

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
