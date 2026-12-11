# Phiếu gán nhãn — benign-python

- Task: https://www.virustotal.com/gui/file/fe13ff24929b14629d05df373260205465162c847e940ecd00afe7a30b182403/behavior
- SHA256: fe13ff24929b14629d05df373260205465162c847e940ecd00afe7a30b182403
- Tệp mẫu: python-3.15.3-amd64.exe
- Sandbox kết luận: (báo cáo không ghi); tag: detect_debug_environment, self_delete, obfuscated
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (0)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|

## Tiến trình (16)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 5084 | python-3.15.3-amd64.exe |  | "C:\Users\<USER>\Desktop\python-3.15.3-amd64.exe" |
| 5292 | python-3.15.3-amd64.exe |  | "C:\Users\<USER>\AppData\Local\Temp\{D7EE59AC-3BC8-4D7D-9C40-41CDD9BF5D26}\.cr\python-3.15.3-amd64.exe" -burn.clean.room="C:\Users\<USER>\Desktop\python-3.15.3… |
| 660 | services.exe |  | C:\Windows\system32\services.exe |
| 800 | svchost.exe |  | C:\Windows\system32\svchost.exe -k DcomLaunch -p |
| 4844 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{49F171DD-B51A-40D3-9A6C-52D674CC729D} |
| 6080 | DllHost.exe |  | C:\Windows\system32\DllHost.exe /Processid:{F32D97DF-E3E5-4CB9-9E3E-0EB5B4E49801} |
| 2612 | wmiprvse.exe |  | C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding |
| 3984 | svchost.exe |  | C:\Windows\system32\svchost.exe -k netsvcs -p -s Winmgmt |
| 776 | svchost.exe |  | C:\Windows\System32\svchost.exe -k NetworkService -p |
| 5996 | svchost.exe |  | C:\Windows\system32\svchost.exe -k UnistackSvcGroup |
| 5768 | svchost.exe |  | C:\Windows\system32\svchost.exe -k LocalService -s W32Time |
| 5372 | lsass.exe |  | C:\Windows\system32\lsass.exe |
| 4328 | svchost.exe |  | C:\Windows\System32\svchost.exe -k LocalSystemNetworkRestricted -p -s WdiSystemHost |
|  |  |  | C:\Users\<USER>\AppData\Local\Temp\{2446A252-BFC0-4135-A15E-0DC4FE338B09}\.be\python-3.15.3-amd64.exe -q -burn.elevated BurnPipe.{12711179-2864-44C4-82E4-45BD0… |
|  |  |  | "C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc |
|  |  |  | C:\Windows\system32\sppsvc.exe |

## Kỹ thuật ATT&CK sandbox tự báo (18)

| ID | Tên |
|---|---|
| T1033 |  |
| T1069 |  |
| T1082 |  |
| T1497 |  |
| T1129 |  |
| T1106 |  |
| T1564 |  |
| T1553.002 |  |
| T1036 |  |
| T1055 |  |
| T1070 |  |
| T1574 |  |
| T1027 |  |
| T1553 |  |
| T1564.003 |  |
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
