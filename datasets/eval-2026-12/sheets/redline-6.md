# Phiếu gán nhãn — redline-6

- Task: https://app.any.run/tasks/3cb72df1-1ed1-4878-9606-fce7396a7f36
- SHA256: 4d598bafdcea52627cc45652e78ba810026ecbcc63a36d026733ee4ff3daf4d0
- Tệp mẫu: 4d598bafdcea52627cc45652e78ba810026ecbcc63a36d026733ee4ff3daf4d0.exe
- Sandbox kết luận: (báo cáo không ghi); tag: susp-lnk, auto-startup, redline, stealer
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (43)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 192.168.100.255 | System | whitelisted | cổng 137, cổng 138 |
| ip | 4.231.128.59 | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 48.192.1.64 | slui.exe | whitelisted | cổng 443, trả lời DNS của activation-v2.sls.microsoft.com |
| ip | 2.16.164.120 | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 23.52.181.212 | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 82.192.72.3 | 4d598bafdcea52627cc45652e78ba810026ecbcc63a36d026733ee4ff3daf4d0.exe | unknown | cổng 55615 |
| ip | 23.3.89.120 | SearchApp.exe | whitelisted | cổng 443, trả lời DNS của www.bing.com |
| url | https://settings-win.data.microsoft.com/settings/v3.0/wsd/muse?ProcessorClockSpeed=3094&FlightIds=&UpdateOfferedDays=4294967295&BranchReadinessLevel=CB&OEMManufacturerName=DELL&IsCloudDomainJoined=0&… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| domain | settings-win.data.microsoft.com | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443 |
| url | https://activation-v2.sls.microsoft.com/SLActivateProduct/SLActivateProduct.asmx?configextension=Retail | slui.exe | whitelisted | cổng 443 |
| domain | activation-v2.sls.microsoft.com | slui.exe | whitelisted | cổng 443 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.2.crl | svchost.exe | whitelisted | cổng 80 |
| domain | www.microsoft.com | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.3.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 80 |
| domain | crl.microsoft.com | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 80 |
| url | https://www.bing.com/threshold/xls.aspx?t=5&dl=1&f=9&wsbc=1 | SearchApp.exe | whitelisted | cổng 443 |
| domain | www.bing.com | SearchApp.exe | whitelisted | cổng 443 |
| ip | 92.123.104.65 | SearchApp.exe | whitelisted | cổng 443 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Time-Stamp%20PCA%202010(1).crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/MicSecSerCA2011_2011-10-18.crl | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 80 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WSD/WaasMedic?os=Windows&osVer=10.0.19041.1.amd64fre.vb_release.191206-&appVer=10.0.19041.3758&ring=Retail&sku=48&deviceClass=Windows.Desktop&loc… | svchost.exe | whitelisted | cổng 443 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.2.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut_2010-06-23.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.3.crl | svchost.exe | whitelisted | cổng 80 |
| domain | google.com |  | whitelisted |  |
| domain | self.events.data.microsoft.com |  | whitelisted |  |
| ip | 142.251.14.101 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.14.138 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.14.139 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.14.113 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.14.102 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.14.100 |  | whitelisted | trả lời DNS của google.com |
| ip | 2.16.164.49 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.3.89.112 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 23.3.89.107 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 23.3.89.123 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 23.3.89.105 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 23.3.89.122 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 23.3.89.106 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 23.3.89.115 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 23.3.89.113 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 20.42.65.89 |  | whitelisted | trả lời DNS của self.events.data.microsoft.com |

## Tiến trình (4)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 2204 | 4d598bafdcea52627cc45652e78ba810026ecbcc63a36d026733ee4ff3daf4d0.exe | 4d598bafdcea52627cc45652e78ba810026ecbcc63a36d026733ee4ff3daf4d0.exe | "C:\Users\admin\Desktop\4d598bafdcea52627cc45652e78ba810026ecbcc63a36d026733ee4ff3daf4d0.exe" |
| 7300 | conhost.exe | 4d598bafdcea52627cc45652e78ba810026ecbcc63a36d026733ee4ff3daf4d0.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 7320 | 4d598bafdcea52627cc45652e78ba810026ecbcc63a36d026733ee4ff3daf4d0.exe | explorer.exe | "C:\Users\admin\Desktop\4d598bafdcea52627cc45652e78ba810026ecbcc63a36d026733ee4ff3daf4d0.exe" |
| 7608 | slui.exe | svchost.exe | C:\WINDOWS\System32\slui.exe -Embedding |

## Kỹ thuật ATT&CK sandbox tự báo (1)

| ID | Tên |
|---|---|
| T1547.001 | Registry Run Keys / Startup Folder |

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
