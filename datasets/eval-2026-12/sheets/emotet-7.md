# Phiếu gán nhãn — emotet-7

- Task: https://app.any.run/tasks/5d03cde8-ff33-4e8d-b196-ac2d0b025cf2
- SHA256: ac2309dcfaaf6e95c5de49910db3c8fdc44ce36948ad5fa61320cab0315b0b5b
- Tệp mẫu: mount.exe
- Sandbox kết luận: (báo cáo không ghi); tag: emotet, stealer, trojan
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (45)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 192.168.100.255 | System | whitelisted | cổng 137, cổng 138 |
| ip | 51.124.78.146 | svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 23.216.77.28 | MoUsoCoreWorker.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 23.35.229.160 | MoUsoCoreWorker.exe, SIHClient.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 172.211.123.249 | svchost.exe | whitelisted | cổng 443, trả lời DNS của client.wns.windows.com |
| ip | 20.190.160.5 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| ip | 2.17.190.73 | svchost.exe | whitelisted | cổng 80, trả lời DNS của ocsp.digicert.com |
| ip | 200.51.94.251 | generickeydef.exe | unknown | cổng 80 |
| ip | 20.109.210.53 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của slscr.update.microsoft.com |
| ip | 52.165.164.15 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của fe3cr.delivery.mp.microsoft.com |
| ip | 162.241.208.52 | generickeydef.exe | unknown | cổng 8080 |
| ip | 167.71.10.37 | generickeydef.exe | unknown | cổng 8080 |
| ip | 40.91.76.224 | slui.exe | whitelisted | cổng 443, trả lời DNS của activation-v2.sls.microsoft.com |
| ip | 104.131.44.150 | generickeydef.exe | unknown | cổng 8080 |
| ip | 94.192.225.46 | generickeydef.exe | unknown | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Secure%20Server%20CA%202.1.crl | SIHClient.exe | whitelisted | cổng 80 |
| domain | www.microsoft.com | MoUsoCoreWorker.exe, SIHClient.exe | whitelisted | cổng 80 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBSAUQYBMq2awn1Rh6Doh%2FsBYgFV7gQUA95QNVbRTLtm8KPiGxvDl7I90VUCEAJ0LqoXyo4hxxe7H%2Fz9DKA%3D | svchost.exe | whitelisted | cổng 80 |
| domain | ocsp.digicert.com | svchost.exe | whitelisted | cổng 80 |
| url | http://200.51.94.251/acquire/psec/ | generickeydef.exe | unknown | cổng 80 |
| domain | 200.51.94.251 | generickeydef.exe | unknown | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Product%20Root%20Certificate%20Authority%202018.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl | MoUsoCoreWorker.exe | whitelisted | cổng 80 |
| domain | crl.microsoft.com | MoUsoCoreWorker.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/MicSecSerCA2011_2011-10-18.crl | MoUsoCoreWorker.exe | whitelisted | cổng 80 |
| domain | google.com |  | whitelisted |  |
| domain | settings-win.data.microsoft.com |  | whitelisted |  |
| domain | client.wns.windows.com |  | whitelisted |  |
| domain | login.live.com |  | whitelisted |  |
| domain | slscr.update.microsoft.com |  | whitelisted |  |
| domain | fe3cr.delivery.mp.microsoft.com |  | whitelisted |  |
| domain | activation-v2.sls.microsoft.com |  | whitelisted |  |
| domain | nexusrules.officeapps.live.com |  | whitelisted |  |
| domain | dns.msftncsi.com |  | whitelisted |  |
| ip | 142.250.185.174 |  | whitelisted | trả lời DNS của google.com |
| ip | 23.216.77.6 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 40.126.32.74 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.32.68 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.64 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.3 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.17 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.32.133 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.65 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 52.111.243.30 |  | whitelisted | trả lời DNS của nexusrules.officeapps.live.com |
| ip | 131.107.255.255 |  | whitelisted | trả lời DNS của dns.msftncsi.com |

## Tiến trình (7)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 1244 | slui.exe | svchost.exe | C:\WINDOWS\System32\slui.exe -Embedding |
| 7308 | mount.exe | explorer.exe | "C:\Users\admin\AppData\Local\Temp\mount.exe" |
| 7324 | mount.exe | mount.exe | --41db099d |
| 7428 | generickeydef.exe | mount.exe | "C:\Users\admin\AppData\Local\generickeydef\generickeydef.exe" |
| 7452 | generickeydef.exe | generickeydef.exe | --d82545ba |
| 7492 | SppExtComObj.Exe | svchost.exe | C:\WINDOWS\system32\SppExtComObj.exe -Embedding |
| 7524 | slui.exe | SppExtComObj.Exe | "C:\WINDOWS\System32\SLUI.exe" RuleId=3482d82e-ca2c-4e1f-8864-da0267b484b2;Action=AutoActivate;AppId=55c92734-d682-4d71-983e-d6ec3f16059f;SkuId=4de7cb65-cdf1-4… |

## Kỹ thuật ATT&CK sandbox tự báo (0)

| ID | Tên |
|---|---|

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
