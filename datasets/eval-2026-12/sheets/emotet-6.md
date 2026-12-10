# Phiếu gán nhãn — emotet-6

- Task: https://app.any.run/tasks/322cb404-f546-447d-acc3-b2002d381b98
- SHA256: 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3
- Tệp mẫu: 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3
- Sandbox kết luận: (báo cáo không ghi); tag: emotet, stealer
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (44)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 192.168.100.255 | System | whitelisted | cổng 137, cổng 138 |
| ip | 51.104.136.2 | MoUsoCoreWorker.exe, RUXIMICS.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 173.230.145.224 | systemhost.exe | unknown | cổng 8080 |
| ip | 20.190.160.66 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| ip | 2.17.190.73 | svchost.exe | whitelisted | cổng 80, trả lời DNS của ocsp.digicert.com |
| ip | 40.127.240.158 | svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 23.216.77.6 | svchost.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 95.101.149.131 | SIHClient.exe, svchost.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 52.149.20.212 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của slscr.update.microsoft.com |
| ip | 52.165.164.15 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của fe3cr.delivery.mp.microsoft.com |
| ip | 158.69.199.223 | systemhost.exe | unknown | cổng 8080 |
| ip | 20.83.72.98 | slui.exe | whitelisted | cổng 443, trả lời DNS của activation-v2.sls.microsoft.com |
| ip | 74.208.17.10 | systemhost.exe | unknown | cổng 8080 |
| ip | 23.3.109.48 | svchost.exe | whitelisted | cổng 80, trả lời DNS của x1.c.lencr.org |
| ip | 93.180.157.92 | systemhost.exe | unknown | cổng 443 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBSAUQYBMq2awn1Rh6Doh%2FsBYgFV7gQUA95QNVbRTLtm8KPiGxvDl7I90VUCEAJ0LqoXyo4hxxe7H%2Fz9DKA%3D | svchost.exe | whitelisted | cổng 80 |
| domain | ocsp.digicert.com | svchost.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl | svchost.exe | whitelisted | cổng 80 |
| domain | crl.microsoft.com | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Product%20Root%20Certificate%20Authority%202018.crl | SIHClient.exe | whitelisted | cổng 80 |
| domain | www.microsoft.com | SIHClient.exe, svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/MicSecSerCA2011_2011-10-18.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Secure%20Server%20CA%202.1.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://x1.c.lencr.org/ | svchost.exe | whitelisted | cổng 80 |
| domain | x1.c.lencr.org | svchost.exe | whitelisted | cổng 80 |
| domain | settings-win.data.microsoft.com |  | whitelisted |  |
| domain | google.com |  | whitelisted |  |
| domain | login.live.com |  | whitelisted |  |
| domain | slscr.update.microsoft.com |  | whitelisted |  |
| domain | fe3cr.delivery.mp.microsoft.com |  | whitelisted |  |
| domain | self.events.data.microsoft.com |  | whitelisted |  |
| domain | activation-v2.sls.microsoft.com |  | whitelisted |  |
| domain | nexusrules.officeapps.live.com |  | whitelisted |  |
| ip | 142.250.185.110 |  | whitelisted | trả lời DNS của google.com |
| ip | 20.190.160.17 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.32.68 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.65 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.5 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.32.72 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.128 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.64 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 23.216.77.28 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 20.44.10.122 |  | whitelisted | trả lời DNS của self.events.data.microsoft.com |
| ip | 52.111.229.48 |  | whitelisted | trả lời DNS của nexusrules.officeapps.live.com |

## Tiến trình (9)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 768 | systemhost.exe | systemhost.exe | "C:\Users\admin\AppData\Local\Microsoft\Windows\systemhost.exe" |
| 888 | systemhost.exe | systemhost.exe | "C:\Users\admin\AppData\Local\Microsoft\Windows\systemhost.exe" |
| 2220 | 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe | 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe | "C:\Users\admin\AppData\Local\Temp\6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe" |
| 2292 | systemhost.exe | systemhost.exe | "C:\Users\admin\AppData\Local\Microsoft\Windows\systemhost.exe" |
| 4120 | systemhost.exe | 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe | "C:\Users\admin\AppData\Local\Microsoft\Windows\systemhost.exe" |
| 4684 | 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe | 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe | "C:\Users\admin\AppData\Local\Temp\6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe" |
| 5424 | 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe | 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe | "C:\Users\admin\AppData\Local\Temp\6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe" |
| 5716 | 6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe | explorer.exe | "C:\Users\admin\AppData\Local\Temp\6ba0bfb9532c802cfa8abb9884ace2fa917b13a11731f5a16a6ca581a966b4c3.exe" |
| 6164 | slui.exe | svchost.exe | C:\WINDOWS\System32\slui.exe -Embedding |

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
