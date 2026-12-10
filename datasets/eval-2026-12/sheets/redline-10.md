# Phiếu gán nhãn — redline-10

- Task: https://app.any.run/tasks/c4232391-bb58-43ac-bb68-0bee1edc5859
- SHA256: 6630b43aa6aed23ad6bca86985f38e0dc5d55e0a79c13e62144dcc87a928ad2a
- Tệp mẫu: file
- Sandbox kết luận: (báo cáo không ghi); tag: auto-reg, stealc, stealer, redline, metastealer, anti-evasion, clipper, diamotrix, python, auto, generic, amadey, botnet, golang, loader, rdp, inno, installer, delphi, crypto-regex, upx
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (95)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 192.168.100.255 | System | whitelisted | cổng 137, cổng 138 |
| ip | 51.124.78.146 | MoUsoCoreWorker.exe, RUXIMICS.exe | whitelisted | cổng 443 |
| ip | 184.86.251.7 | SearchApp.exe | whitelisted | cổng 443, trả lời DNS của www.bing.com |
| ip | 172.66.2.5 | svchost.exe | whitelisted | cổng 80, trả lời DNS của ocsp.digicert.com |
| ip | 204.79.197.203 |  | whitelisted | cổng 80, trả lời DNS của oneocsp.microsoft.com |
| ip | 172.211.123.250 | svchost.exe | whitelisted | cổng 443, trả lời DNS của client.wns.windows.com |
| ip | 20.190.159.64 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| ip | 51.104.136.2 | svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 184.24.77.35 | svchost.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 23.52.181.212 | svchost.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 196.251.107.130 | sysicvovp.exe | malicious | cổng 80 |
| ip | 196.251.107.104 | sysdopx.exe | malicious | cổng 1912 |
| ip | 62.60.226.159 | explorer.exe, syshost.exe | malicious | cổng 80 |
| ip | 158.94.208.102 | syshost.exe | unknown | cổng 80 |
| ip | 178.16.53.7 | syshost.exe | malicious | cổng 80 |
| ip | 40.127.240.158 | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 74.178.76.128 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của slscr.update.microsoft.com |
| ip | 23.59.18.102 | SIHClient.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 13.95.31.18 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của fe3cr.delivery.mp.microsoft.com |
| ip | 48.192.1.65 | slui.exe | whitelisted | cổng 443, trả lời DNS của activation-v2.sls.microsoft.com |
| ip | 184.24.77.37 | svchost.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| url | https://settings-win.data.microsoft.com/settings/v3.0/OneSettings/Client?OSVersionFull=10.0.19045.4046.amd64fre.vb_release.191206-1406&LocalDeviceID=s%3ABAD99146-31D3-4EC6-A1A4-BE76F32BA5D4&FlightRin… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| domain | settings-win.data.microsoft.com | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WSD/UpdateHealthTools?os=Windows&osVer=10.0.19041.1.amd64fre.vb_release.191206-&sku=48&deviceClass=Windows.Desktop&locale=en-US&deviceId=s:BAD991… | svchost.exe | whitelisted | cổng 443 |
| url | https://slscr.update.microsoft.com/SLS/%7B522D76A4-93E1-47F8-B8CE-07C937AD1A1E%7D/x64/10.0.19045.4046/0?CH=686&L=en-US&P=&PT=0x30&WUA=10.0.19041.3996&MK=DELL&MD=DELL | SIHClient.exe | whitelisted | cổng 443 |
| domain | slscr.update.microsoft.com | SIHClient.exe | whitelisted | cổng 443 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBTrjrydRyt%2BApF3GSPypfHBxR5XtQQUs9tIpPmhxdiuNkHMEWNpYim8S8YCEAjTxtAB8my1oj8MfWpz%2F7Y%3D |  | whitelisted | cổng 80 |
| domain | ocsp.digicert.com | svchost.exe | whitelisted | cổng 80 |
| url | https://fe3cr.delivery.mp.microsoft.com/clientwebservice/ping | SIHClient.exe | whitelisted | cổng 443 |
| domain | fe3cr.delivery.mp.microsoft.com | SIHClient.exe | whitelisted | cổng 443 |
| url | https://slscr.update.microsoft.com/sls/ping | SIHClient.exe | whitelisted | cổng 443 |
| url | https://slscr.update.microsoft.com/SLS/%7BE7A50285-D08D-499D-9FF8-180FDC2332BC%7D/x64/10.0.19045.4046/0?CH=686&L=en-US&P=&PT=0x30&WUA=10.0.19041.3996&MK=DELL&MD=DELL | SIHClient.exe | whitelisted | cổng 443 |
| url | http://oneocsp.microsoft.com/ocsp/MFQwUjBQME4wTDAJBgUrDgMCGgUABBQ3L3%2F%2Fa6ADK8NraY2GXzVaYrHG4AQUb6t%2B2v%2BXQ3LsO2d33oJhNYhHQoUCEzMAAAAGb6JMMcOVb6sAAAAAAAY%3D |  | whitelisted | cổng 80 |
| domain | oneocsp.microsoft.com |  | whitelisted | cổng 80 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WSD/WaaSAssessment?os=Windows&osVer=10.0.19041.1.amd64fre.vb_release.191206-&ring=Retail&sku=48&deviceClass=Windows.Desktop&locale=en-US&deviceId… | svchost.exe | whitelisted | cổng 443 |
| url | http://178.16.53.7/cvdfnaFJBmC1/index.php | syshost.exe | malicious | cổng 80 |
| domain | 178.16.53.7 | syshost.exe | malicious | cổng 80 |
| url | http://62.60.226.159/zbuyowgn/data.php | explorer.exe | malicious | cổng 80 |
| domain | 62.60.226.159 | explorer.exe, syshost.exe | malicious | cổng 80 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/FlightSettings/FSService?ProcessorClockSpeed=3094&IsRetailOS=1&OEMManufacturerName=DELL&FlightingPolicyValue=3&EnablePreviewBuilds=4294967295&OSV… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| url | https://login.live.com/RST2.srf | svchost.exe | whitelisted | cổng 443 |
| domain | login.live.com | svchost.exe | whitelisted | cổng 443 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Product%20Root%20Certificate%20Authority%202018.crl | SIHClient.exe | whitelisted | cổng 80 |
| domain | www.microsoft.com | SIHClient.exe, svchost.exe | whitelisted | cổng 80 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WaaS/FeatureManagement?IsCloudDomainJoined=0&ProcessorIdentifier=AMD64%20Family%2023%20Model%201%20Stepping%202&CurrentBranch=vb_release&AccountF… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| url | http://196.251.107.130/d3c530aa5a241a37405b.php | sysicvovp.exe | malicious | cổng 80 |
| domain | 196.251.107.130 | sysicvovp.exe | malicious | cổng 80 |
| url | http://62.60.226.159/kunabpfhu.exe | syshost.exe | malicious | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Secure%20Server%20CA%202.1.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://158.94.208.102/cvdfnaFJBmC2/index.php | syshost.exe | unknown | cổng 80 |
| domain | 158.94.208.102 | syshost.exe | unknown | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.2.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.3.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut_2010-06-23.crl | svchost.exe | whitelisted | cổng 80 |
| domain | crl.microsoft.com | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.2.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBSAUQYBMq2awn1Rh6Doh%2FsBYgFV7gQUA95QNVbRTLtm8KPiGxvDl7I90VUCEAJ0LqoXyo4hxxe7H%2Fz9DKA%3D | svchost.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/MicSecSerCA2011_2011-10-18.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.3.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Time-Stamp%20PCA%202010(1).crl | svchost.exe | whitelisted | cổng 80 |
| domain | www.bing.com |  | whitelisted |  |
| domain | google.com |  | whitelisted |  |
| domain | client.wns.windows.com |  | whitelisted |  |
| domain | pet8ncr6lap4jyn2hwl0fujydshwbqfu9ods7mbq.com |  | unknown |  |
| domain | activation-v2.sls.microsoft.com |  | whitelisted |  |
| domain | gnzmvq3f2himkfhhxtfeyzqsoztcfgwrs63f.com |  | unknown |  |
| domain | nexusrules.officeapps.live.com |  | whitelisted |  |
| ip | 184.86.251.4 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 184.86.251.13 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 184.86.251.14 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 184.86.251.12 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 184.86.251.9 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 192.178.203.113 |  | whitelisted | trả lời DNS của google.com |
| ip | 192.178.203.139 |  | whitelisted | trả lời DNS của google.com |
| ip | 192.178.203.138 |  | whitelisted | trả lời DNS của google.com |
| ip | 192.178.203.102 |  | whitelisted | trả lời DNS của google.com |
| ip | 192.178.203.100 |  | whitelisted | trả lời DNS của google.com |
| ip | 192.178.203.101 |  | whitelisted | trả lời DNS của google.com |
| ip | 162.159.142.9 |  | whitelisted | trả lời DNS của ocsp.digicert.com |
| ip | 40.126.31.1 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.130 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.75 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.3 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.73 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.130 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.128 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 184.24.77.12 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 184.24.77.23 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 184.24.77.11 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 184.24.77.7 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 184.24.77.6 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 184.24.77.38 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 184.24.77.10 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 52.111.227.11 |  | whitelisted | trả lời DNS của nexusrules.officeapps.live.com |

## Tiến trình (43)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 1584 | slui.exe | svchost.exe | C:\WINDOWS\System32\slui.exe -Embedding |
| 2244 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99syshost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99syshost.exe" /f |
| 2336 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99syshost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99syshost.exe" /f |
| 2456 | sysicvovp.exe | file.exe | "C:\Users\admin\AppData\Roaming\sysicvovp.exe" |
| 2764 | cmd.exe | syshost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99syshost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99syshost.exe" /f |
| 3120 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 3208 | szonix.exe | kunabpfhu.exe | "C:\Users\admin\AppData\Roaming\szonix.exe" |
| 3224 | kunabpfhu.exe | syshost.exe | "C:\Users\admin\AppData\Local\Temp\10002290101\kunabpfhu.exe" |
| 3696 | $99syshost.exe | explorer.exe | C:\Users\admin\Documents\$99syshost.exe |
| 3716 | file.exe | explorer.exe | "C:\Users\admin\AppData\Local\Temp\file.exe" |
| 3944 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 4280 | syshost.exe | file.exe | "C:\Users\admin\AppData\Roaming\syshost.exe" |
| 4304 | AvastSvc.exe | sysonye.tmp | "C:\ProgramData\LavenderBlushOrangeRed\AvastSvc.exe" /runassvc |
| 4604 | sysnamic.exe | kunabpfhu.exe | "C:\Users\admin\AppData\Roaming\sysnamic.exe" |
| 4644 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99syshost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99syshost.exe" /f |
| 4664 | syshost.exe | svchost.exe | "C:\Users\admin\AppData\Roaming\syshost.exe" |
| 4972 | explorer.exe |  | C:\WINDOWS\Explorer.EXE |
| 5040 | sysonye.tmp | sysonye.exe | "C:\Users\admin\AppData\Local\Temp\is-7IZPM7492W.tmp\sysonye.tmp" /SL5="$1303CE,4789012,963584,C:\Users\admin\AppData\Roaming\sysonye.exe" |
| 5172 | sysicvovp.exe | kunabpfhu.exe | "C:\Users\admin\AppData\Roaming\sysicvovp.exe" |
| 5308 | scboos.exe | file.exe | "C:\Users\admin\AppData\Roaming\scboos.exe" |
| 5408 | cmd.exe | syshost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99syshost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99syshost.exe" /f |
| 5412 | scboos.exe | kunabpfhu.exe | "C:\Users\admin\AppData\Roaming\scboos.exe" |
| 5796 | scboos.exe | scboos.exe | "C:\Users\admin\AppData\Roaming\scboos.exe" |
| 6476 | cmd.exe | syshost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99syshost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99syshost.exe" /f |
| 6596 | szonix.exe | file.exe | "C:\Users\admin\AppData\Roaming\szonix.exe" |
| 6828 | sysonye.exe | file.exe | "C:\Users\admin\AppData\Roaming\sysonye.exe" |
| 6936 | sysdopx.exe | kunabpfhu.exe | "C:\Users\admin\AppData\Roaming\sysdopx.exe" |
| 7372 | sysdopx.exe | file.exe | "C:\Users\admin\AppData\Roaming\sysdopx.exe" |
| 7668 | sysonye.exe | kunabpfhu.exe | "C:\Users\admin\AppData\Roaming\sysonye.exe" |
| 7680 | scboos.exe | scboos.exe | "C:\Users\admin\AppData\Roaming\scboos.exe" |
| 7716 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99syshost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99syshost.exe" /f |
| 7824 | AvastSvc.exe | sysonye.tmp | "C:\ProgramData\LavenderBlushOrangeRed\AvastSvc.exe" /runassvc |
| 7992 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 8100 | svchost.exe | explorer.exe | C:\Users\admin\Pictures\svchost.exe |
| 8184 | syshost.exe | kunabpfhu.exe | "C:\Users\admin\AppData\Roaming\syshost.exe" |
| 8224 | sysonye.exe | sysonye.tmp | "C:\Users\admin\AppData\Roaming\sysonye.exe" /VERYSILENT /PASSWORD=7767d831-4d85-4cbf-80c4-7596beabfd12 |
| 8352 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 8364 | bbeecafdaeec.exe | explorer.exe | "C:\ProgramData\bbeecafdaeec.exe" |
| 8716 | sysnamic.exe | file.exe | "C:\Users\admin\AppData\Roaming\sysnamic.exe" |
| 8796 | cmd.exe | syshost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99syshost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99syshost.exe" /f |
| 8816 | syshost.exe | svchost.exe | "C:\Users\admin\AppData\Roaming\syshost.exe" |
| 8852 | sysonye.tmp | sysonye.exe | "C:\Users\admin\AppData\Local\Temp\is-LSVR21U561.tmp\sysonye.tmp" /SL5="$D0062,4789012,963584,C:\Users\admin\AppData\Roaming\sysonye.exe" |
| 9148 | sysonye.tmp | sysonye.exe | "C:\Users\admin\AppData\Local\Temp\is-V1DJRWZ59S.tmp\sysonye.tmp" /SL5="$E0062,4789012,963584,C:\Users\admin\AppData\Roaming\sysonye.exe" /VERYSILENT /PASSWORD… |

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
