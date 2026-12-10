# Phiếu gán nhãn — emotet-8

- Task: https://app.any.run/tasks/89e32576-686b-4035-b342-4af17e58ac29
- SHA256: c3ad80d9e8443b1beae2dfe76227770b83fa852b9226f91a5628cb06624d8d9c
- Tệp mẫu: 3d1ad8f5c275b10be10f06b5505bee6ae6c80e60.exe
- Sandbox kết luận: (báo cáo không ghi); tag: emotet
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (70)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 4.231.128.59 | MoUsoCoreWorker.exe, RUXIMICS.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 192.168.100.255 | System | whitelisted | cổng 137, cổng 138 |
| ip | 2.23.209.189 | SearchApp.exe | whitelisted | cổng 443, trả lời DNS của th.bing.com, trả lời DNS của www.bing.com |
| ip | 192.229.221.95 | svchost.exe | whitelisted | cổng 80, trả lời DNS của ocsp.digicert.com |
| ip | 20.190.159.75 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| ip | 2.23.209.150 | SearchApp.exe | whitelisted | cổng 443, trả lời DNS của th.bing.com |
| ip | 184.28.89.167 | svchost.exe | whitelisted | cổng 443, trả lời DNS của go.microsoft.com |
| ip | 51.124.78.146 | MoUsoCoreWorker.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 2.16.164.17 | MoUsoCoreWorker.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 88.221.169.152 | MoUsoCoreWorker.exe, SIHClient.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 190.202.229.74 | d3dramp.exe | unknown | cổng 80 |
| ip | 20.12.23.50 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của slscr.update.microsoft.com |
| ip | 13.85.23.206 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của fe3cr.delivery.mp.microsoft.com |
| ip | 20.73.194.208 | svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 118.69.11.81 | d3dramp.exe | unknown | cổng 7080 |
| ip | 51.104.136.2 | MoUsoCoreWorker.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 40.127.240.158 | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 70.39.251.94 | d3dramp.exe | malicious | cổng 8080 |
| ip | 239.255.255.250 | svchost.exe | whitelisted | cổng 1900 |
| ip | 87.230.25.43 | d3dramp.exe | unknown | cổng 8080 |
| ip | 94.23.62.116 | d3dramp.exe | unknown | cổng 8080 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBTrjrydRyt%2BApF3GSPypfHBxR5XtQQUs9tIpPmhxdiuNkHMEWNpYim8S8YCEAI5PUjXAkJafLQcAAsO18o%3D |  | whitelisted | cổng 80 |
| domain | ocsp.digicert.com | svchost.exe | whitelisted | cổng 80 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBSAUQYBMq2awn1Rh6Doh%2FsBYgFV7gQUA95QNVbRTLtm8KPiGxvDl7I90VUCEAJ0LqoXyo4hxxe7H%2Fz9DKA%3D | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Secure%20Server%20CA%202.1.crl | SIHClient.exe | whitelisted | cổng 80 |
| domain | www.microsoft.com | MoUsoCoreWorker.exe, SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/MicSecSerCA2011_2011-10-18.crl | MoUsoCoreWorker.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Product%20Root%20Certificate%20Authority%202018.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl | MoUsoCoreWorker.exe | whitelisted | cổng 80 |
| domain | crl.microsoft.com | MoUsoCoreWorker.exe | whitelisted | cổng 80 |
| domain | settings-win.data.microsoft.com |  | whitelisted |  |
| domain | google.com |  | whitelisted |  |
| domain | www.bing.com |  | whitelisted |  |
| domain | login.live.com |  | whitelisted |  |
| domain | th.bing.com |  | whitelisted |  |
| domain | go.microsoft.com |  | whitelisted |  |
| domain | slscr.update.microsoft.com |  | whitelisted |  |
| domain | fe3cr.delivery.mp.microsoft.com |  | whitelisted |  |
| domain | nexusrules.officeapps.live.com |  | whitelisted |  |
| domain | self.events.data.microsoft.com |  | whitelisted |  |
| ip | 142.250.185.174 |  | whitelisted | trả lời DNS của google.com |
| ip | 2.23.209.179 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.23.209.193 |  | whitelisted | trả lời DNS của th.bing.com, trả lời DNS của www.bing.com |
| ip | 2.23.209.185 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.23.209.133 |  | whitelisted | trả lời DNS của th.bing.com, trả lời DNS của www.bing.com |
| ip | 2.23.209.187 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.23.209.177 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.23.209.182 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.23.209.130 |  | whitelisted | trả lời DNS của th.bing.com, trả lời DNS của www.bing.com |
| ip | 40.126.31.71 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.2 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.73 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.4 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.73 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.67 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.69 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 2.23.209.149 |  | whitelisted | trả lời DNS của th.bing.com |
| ip | 2.23.209.140 |  | whitelisted | trả lời DNS của th.bing.com |
| ip | 2.23.209.148 |  | whitelisted | trả lời DNS của th.bing.com |
| ip | 2.23.209.176 |  | whitelisted | trả lời DNS của th.bing.com |
| ip | 2.16.164.107 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 2.16.164.24 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 2.16.164.122 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 2.16.164.98 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 2.16.164.114 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 2.16.164.81 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 2.16.164.89 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 2.16.164.42 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 52.111.236.21 |  | whitelisted | trả lời DNS của nexusrules.officeapps.live.com |
| ip | 20.42.65.85 |  | whitelisted | trả lời DNS của self.events.data.microsoft.com |

## Tiến trình (2)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 1196 | d3dramp.exe | 3d1ad8f5c275b10be10f06b5505bee6ae6c80e60.exe | "C:\Users\admin\AppData\Local\provisioningcommandscsp\d3dramp.exe" |
| 5184 | 3d1ad8f5c275b10be10f06b5505bee6ae6c80e60.exe | explorer.exe | "C:\Users\admin\AppData\Local\Temp\3d1ad8f5c275b10be10f06b5505bee6ae6c80e60.exe" |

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
