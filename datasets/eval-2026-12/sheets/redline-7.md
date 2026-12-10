# Phiếu gán nhãn — redline-7

- Task: https://app.any.run/tasks/81a9d7fe-1826-4d0c-8fce-25718dec8e4a
- SHA256: 396f1cb4da29ede25ae6a96ae09db11e093c207fdbb3dd43b5b5fa1bf2828312
- Tệp mẫu: CC Checker by Mirai.exe
- Sandbox kết luận: (báo cáo không ghi); tag: stealc, stealer, auto-reg, amadey, botnet, redline, metastealer, auto, generic, python, golang, rdp, crypto-regex, pyinstaller
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (75)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 51.104.136.2 | MoUsoCoreWorker.exe, RUXIMICS.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 192.168.100.255 | System | whitelisted | cổng 137, cổng 138 |
| ip | 92.122.215.65 | SearchApp.exe | whitelisted | cổng 443, trả lời DNS của www.bing.com |
| ip | 172.66.2.5 | svchost.exe | whitelisted | cổng 80, trả lời DNS của ocsp.digicert.com |
| ip | 204.79.197.203 |  | whitelisted | cổng 80, trả lời DNS của oneocsp.microsoft.com |
| ip | 172.211.123.249 | svchost.exe | whitelisted | cổng 443, trả lời DNS của client.wns.windows.com |
| ip | 196.251.107.130 | snovmx.exe | malicious | cổng 80 |
| ip | 62.60.226.159 | vnwzq.exe | malicious | cổng 80 |
| ip | 196.251.107.104 | sysmnom.exe | malicious | cổng 1912 |
| ip | 20.190.159.128 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| ip | 4.231.128.59 | svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 23.55.110.211 | svchost.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 88.221.169.152 | svchost.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 158.94.208.102 | defconhost.exe | malicious | cổng 80 |
| ip | 178.16.53.7 | defconhost.exe | malicious | cổng 80 |
| ip | 51.124.78.146 | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 74.178.240.61 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của slscr.update.microsoft.com |
| ip | 23.59.18.102 | SIHClient.exe, svchost.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 135.232.92.97 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của fe3cr.delivery.mp.microsoft.com |
| ip | 48.192.1.64 | slui.exe | whitelisted | cổng 443, trả lời DNS của activation-v2.sls.microsoft.com |
| ip | 2.16.164.120 | svchost.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| url | http://62.60.226.159/xvzpjyddlu/getdata.php | vnwzq.exe | malicious | cổng 80 |
| domain | 62.60.226.159 | vnwzq.exe | malicious | cổng 80 |
| url | http://196.251.107.130/d3c530aa5a241a37405b.php | snovmx.exe | malicious | cổng 80 |
| domain | 196.251.107.130 | snovmx.exe | malicious | cổng 80 |
| url | http://oneocsp.microsoft.com/ocsp/MFQwUjBQME4wTDAJBgUrDgMCGgUABBQ3L3%2F%2Fa6ADK8NraY2GXzVaYrHG4AQUb6t%2B2v%2BXQ3LsO2d33oJhNYhHQoUCEzMAAAAGb6JMMcOVb6sAAAAAAAY%3D |  | whitelisted | cổng 80 |
| domain | oneocsp.microsoft.com |  | whitelisted | cổng 80 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBTrjrydRyt%2BApF3GSPypfHBxR5XtQQUs9tIpPmhxdiuNkHMEWNpYim8S8YCEAjTxtAB8my1oj8MfWpz%2F7Y%3D |  | whitelisted | cổng 80 |
| domain | ocsp.digicert.com | svchost.exe | whitelisted | cổng 80 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBSAUQYBMq2awn1Rh6Doh%2FsBYgFV7gQUA95QNVbRTLtm8KPiGxvDl7I90VUCEAJ0LqoXyo4hxxe7H%2Fz9DKA%3D | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/MicSecSerCA2011_2011-10-18.crl | svchost.exe | whitelisted | cổng 80 |
| domain | www.microsoft.com | SIHClient.exe, svchost.exe | whitelisted | cổng 80 |
| url | http://178.16.53.7/cvdfnaFJBmC1/index.php | defconhost.exe | malicious | cổng 80 |
| domain | 178.16.53.7 | defconhost.exe | malicious | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Product%20Root%20Certificate%20Authority%202018.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Secure%20Server%20CA%202.1.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Time-Stamp%20PCA%202010(1).crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.2.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.3.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.3.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.2.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut_2010-06-23.crl | svchost.exe | whitelisted | cổng 80 |
| domain | crl.microsoft.com | svchost.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl | svchost.exe | whitelisted | cổng 80 |
| domain | settings-win.data.microsoft.com |  | whitelisted |  |
| domain | self.events.data.microsoft.com |  | whitelisted |  |
| domain | google.com |  | whitelisted |  |
| domain | www.bing.com |  | whitelisted |  |
| domain | client.wns.windows.com |  | whitelisted |  |
| domain | login.live.com |  | whitelisted |  |
| domain | slscr.update.microsoft.com |  | whitelisted |  |
| domain | fe3cr.delivery.mp.microsoft.com |  | whitelisted |  |
| domain | activation-v2.sls.microsoft.com |  | whitelisted |  |
| domain | nexusrules.officeapps.live.com |  | whitelisted |  |
| ip | 51.116.246.105 |  | whitelisted | trả lời DNS của self.events.data.microsoft.com |
| ip | 142.250.201.78 |  | whitelisted | trả lời DNS của google.com |
| ip | 92.122.215.95 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.20.142.251 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 92.122.215.72 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.20.142.138 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.20.142.154 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 92.122.215.53 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 92.122.215.74 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 92.122.215.56 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 162.159.142.9 |  | whitelisted | trả lời DNS của ocsp.digicert.com |
| ip | 40.126.31.131 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.4 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.71 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.64 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.130 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.73 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.68 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 23.55.110.193 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 2.16.164.49 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 52.111.243.29 |  | whitelisted | trả lời DNS của nexusrules.officeapps.live.com |

## Tiến trình (27)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 1188 | vnwzq.exe | explorer.exe | C:\ProgramData\vnwzq.exe |
| 1400 | defconhost.exe | svchost.exe | "C:\Users\admin\AppData\Roaming\defconhost.exe" |
| 2780 | cmd.exe | defconhost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 3352 | svchost.exe | explorer.exe | C:\Users\admin\Pictures\svchost.exe |
| 3404 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 4220 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 4292 | sysipvs.exe | CC Checker by Mirai.exe | "C:\Users\admin\AppData\Roaming\sysipvs.exe" |
| 4700 | syshuge.exe | explorer.exe | C:\Users\admin\AppData\Roaming\syshuge.exe |
| 4972 | explorer.exe |  | C:\WINDOWS\Explorer.EXE |
| 5440 | conhost.exe | updater.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 5608 | vnwzq.exe | sysipvs.exe | "C:\ProgramData\vnwzq.exe" /r |
| 6020 | updater.exe | sysnkk.exe | "C:\Users\admin\AppData\Local\Temp\updater.exe" |
| 6216 | sysmnom.exe | CC Checker by Mirai.exe | "C:\Users\admin\AppData\Roaming\sysmnom.exe" |
| 6472 | sysppl.exe | CC Checker by Mirai.exe | "C:\Users\admin\AppData\Roaming\sysppl.exe" |
| 6488 | syshuge.exe | CC Checker by Mirai.exe | "C:\Users\admin\AppData\Roaming\syshuge.exe" |
| 6796 | sysnkk.exe | CC Checker by Mirai.exe | "C:\Users\admin\AppData\Roaming\sysnkk.exe" |
| 7960 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 7988 | slui.exe | svchost.exe | C:\WINDOWS\System32\slui.exe -Embedding |
| 8196 | defconhost.exe | CC Checker by Mirai.exe | "C:\Users\admin\AppData\Roaming\defconhost.exe" |
| 8264 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 8312 | cmd.exe | defconhost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 8388 | snovmx.exe | CC Checker by Mirai.exe | "C:\Users\admin\AppData\Roaming\snovmx.exe" |
| 8564 | defconhost.exe | svchost.exe | "C:\Users\admin\AppData\Roaming\defconhost.exe" |
| 8640 | updater.exe | updater.exe | "C:\Users\admin\AppData\Local\Temp\updater.exe" |
| 8688 | CC Checker by Mirai.exe | explorer.exe | "C:\Users\admin\AppData\Local\Temp\CC Checker by Mirai.exe" |
| 9056 | sykkrc.exe | CC Checker by Mirai.exe | "C:\Users\admin\AppData\Roaming\sykkrc.exe" |
| 9184 | $99defconhost.exe | explorer.exe | C:\Users\admin\Documents\$99defconhost.exe |

## Kỹ thuật ATT&CK sandbox tự báo (3)

| ID | Tên |
|---|---|
| T1547.001 | Registry Run Keys / Startup Folder |
| T1555.003 | Credentials from Web Browsers |
| T1053.005 | Scheduled Task |

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
