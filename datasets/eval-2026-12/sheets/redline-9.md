# Phiếu gán nhãn — redline-9

- Task: https://app.any.run/tasks/cd2b6bef-487e-4033-9697-7ea64a777832
- SHA256: 06f42fa9e9d8f0c01a7c560490ea71e4cc582069527a5336cdfc299ed1e67c32
- Tệp mẫu: file
- Sandbox kết luận: (báo cáo không ghi); tag: stealer, stealc, amadey, botnet, auto-reg, anti-evasion, redline, metastealer, python, auto, generic, golang, loader, rdp, delphi, inno, installer, crypto-regex
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (91)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 192.168.100.255 | System | whitelisted | cổng 137, cổng 138 |
| ip | 4.231.128.59 | MoUsoCoreWorker.exe, RUXIMICS.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 172.211.123.249 | svchost.exe | whitelisted | cổng 443, trả lời DNS của client.wns.windows.com |
| ip | 20.190.160.17 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| ip | 184.30.131.245 | svchost.exe | whitelisted | cổng 80, trả lời DNS của ocsp.digicert.com |
| ip | 196.251.107.130 | seqgg.exe, sibpoei.exe | malicious | cổng 80 |
| ip | 51.104.136.2 | svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 23.53.42.18 | svchost.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 23.52.181.212 | SIHClient.exe, svchost.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 62.60.226.159 | defconhost.exe, seqgg.exe | malicious | cổng 80 |
| ip | 196.251.107.104 | sysapi.exe | malicious | cổng 1912 |
| ip | 158.94.208.102 | defconhost.exe | malicious, unknown | cổng 80 |
| ip | 178.16.53.7 | defconhost.exe | malicious, unknown | cổng 80 |
| ip | 74.178.240.61 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của slscr.update.microsoft.com |
| ip | 20.165.94.54 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của fe3cr.delivery.mp.microsoft.com |
| ip | 48.192.1.64 | slui.exe | whitelisted | cổng 443, trả lời DNS của activation-v2.sls.microsoft.com |
| ip | 88.221.169.152 | svchost.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 23.55.110.193 | svchost.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 128.24.231.65 | slui.exe | whitelisted | cổng 443, trả lời DNS của activation-v2.sls.microsoft.com |
| ip | 40.126.29.10 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| url | https://settings-win.data.microsoft.com/settings/v3.0/OneSettings/Client?OSVersionFull=10.0.19045.4046.amd64fre.vb_release.191206-1406&LocalDeviceID=s%3ABAD99146-31D3-4EC6-A1A4-BE76F32BA5D4&FlightRin… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| domain | settings-win.data.microsoft.com | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WSD/UpdateHealthTools?os=Windows&osVer=10.0.19041.1.amd64fre.vb_release.191206-&sku=48&deviceClass=Windows.Desktop&locale=en-US&deviceId=s:BAD991… | svchost.exe | whitelisted | cổng 443 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBQ50otx%2Fh0Ztl%2Bz8SiPI7wEWVxDlQQUTiJUIBiV5uNu5g%2F6%2BrkS7QYXjzkCEAz1vQYrVgL0erhQLCPM8GY%3D | svchost.exe | whitelisted | cổng 80 |
| domain | ocsp.digicert.com | svchost.exe | whitelisted | cổng 80 |
| url | http://196.251.107.130/d3c530aa5a241a37405b.php | sibpoei.exe | malicious | cổng 80 |
| domain | 196.251.107.130 | seqgg.exe, sibpoei.exe | malicious | cổng 80 |
| url | https://slscr.update.microsoft.com/SLS/%7B522D76A4-93E1-47F8-B8CE-07C937AD1A1E%7D/x64/10.0.19045.4046/0?CH=686&L=en-US&P=&PT=0x30&WUA=10.0.19041.3996&MK=DELL&MD=DELL | SIHClient.exe | whitelisted | cổng 443 |
| domain | slscr.update.microsoft.com | SIHClient.exe | whitelisted | cổng 443 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl | svchost.exe | whitelisted | cổng 80 |
| domain | crl.microsoft.com | svchost.exe | whitelisted | cổng 80 |
| url | http://196.251.107.130/xvzpjyddlu/getdata.php | seqgg.exe | malicious | cổng 80 |
| url | https://fe3cr.delivery.mp.microsoft.com/clientwebservice/ping | SIHClient.exe | whitelisted | cổng 443 |
| domain | fe3cr.delivery.mp.microsoft.com | SIHClient.exe | whitelisted | cổng 443 |
| url | https://slscr.update.microsoft.com/sls/ping | SIHClient.exe | whitelisted | cổng 443 |
| url | https://slscr.update.microsoft.com/SLS/%7BE7A50285-D08D-499D-9FF8-180FDC2332BC%7D/x64/10.0.19045.4046/0?CH=686&L=en-US&P=&PT=0x30&WUA=10.0.19041.3996&MK=DELL&MD=DELL | SIHClient.exe | whitelisted | cổng 443 |
| url | http://www.microsoft.com/pkiops/crl/MicSecSerCA2011_2011-10-18.crl | svchost.exe | whitelisted | cổng 80 |
| domain | www.microsoft.com | SIHClient.exe, svchost.exe | whitelisted | cổng 80 |
| url | https://login.live.com/RST2.srf | svchost.exe | whitelisted | cổng 443 |
| domain | login.live.com | svchost.exe | whitelisted | cổng 443 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WSD/WaaSAssessment?os=Windows&osVer=10.0.19041.1.amd64fre.vb_release.191206-&ring=Retail&sku=48&deviceClass=Windows.Desktop&locale=en-US&deviceId… | svchost.exe | whitelisted | cổng 443 |
| url | http://62.60.226.159/NuclearBomb.exe | defconhost.exe, seqgg.exe | malicious | cổng 80 |
| domain | 62.60.226.159 | defconhost.exe, seqgg.exe | malicious | cổng 80 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/FlightSettings/FSService?ProcessorClockSpeed=3094&IsRetailOS=1&OEMManufacturerName=DELL&FlightingPolicyValue=3&EnablePreviewBuilds=4294967295&OSV… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| url | http://158.94.208.102/cvdfnaFJBmC2/index.php | defconhost.exe | unknown | cổng 80 |
| domain | 158.94.208.102 | defconhost.exe | unknown | cổng 80 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WaaS/FeatureManagement?IsCloudDomainJoined=0&ProcessorIdentifier=AMD64%20Family%2023%20Model%201%20Stepping%202&CurrentBranch=vb_release&AccountF… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| url | http://178.16.53.7/cvdfnaFJBmC1/index.php | defconhost.exe | malicious, unknown | cổng 80 |
| domain | 178.16.53.7 | defconhost.exe | malicious, unknown | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Product%20Root%20Certificate%20Authority%202018.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Secure%20Server%20CA%202.1.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.2.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.3.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.3.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.2.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut_2010-06-23.crl | svchost.exe | whitelisted | cổng 80 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBSAUQYBMq2awn1Rh6Doh%2FsBYgFV7gQUA95QNVbRTLtm8KPiGxvDl7I90VUCEAJ0LqoXyo4hxxe7H%2Fz9DKA%3D | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Time-Stamp%20PCA%202010(1).crl | svchost.exe | whitelisted | cổng 80 |
| domain | self.events.data.microsoft.com |  | whitelisted |  |
| domain | google.com |  | whitelisted |  |
| domain | client.wns.windows.com |  | whitelisted |  |
| domain | uo8sm6qk4oi2mg0keyicwgaueyscwqauo8sm6qk4oi2mg0keyicwgaueysc.com |  | unknown |  |
| domain | pet8ncr6lap4jyn2hwl0fujydshwbqfu9ods7mbq.com |  | unknown |  |
| domain | activation-v2.sls.microsoft.com |  | whitelisted |  |
| domain | nexusrules.officeapps.live.com |  | whitelisted |  |
| ip | 13.89.179.8 |  | whitelisted | trả lời DNS của self.events.data.microsoft.com |
| ip | 172.217.16.174 |  | whitelisted | trả lời DNS của google.com |
| ip | 20.190.160.132 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.32.74 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.2 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.20 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.66 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.32.136 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.32.140 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.157.2 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.29.11 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.29.5 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.157.13 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.157.0 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.157.14 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.29.14 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 23.53.41.249 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.53.41.242 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.53.42.67 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.53.42.34 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.53.42.33 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.53.42.25 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.53.41.243 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.53.42.24 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.55.110.211 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 52.111.229.19 |  | whitelisted | trả lời DNS của nexusrules.officeapps.live.com |

## Tiến trình (52)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 524 | syconbs.tmp | syconbs.exe | "C:\Users\admin\AppData\Local\Temp\is-E39D8XIPG3.tmp\syconbs.tmp" /SL5="$1D0364,4789012,963584,C:\Users\admin\AppData\Roaming\syconbs.exe" |
| 1488 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 1584 | sysdata.exe | sysdata.exe | "C:\Users\admin\AppData\Roaming\sysdata.exe" |
| 1676 | sibpoei.exe | NuclearBomb.exe | "C:\Users\admin\AppData\Roaming\sibpoei.exe" |
| 1848 | sysdata.exe | file.exe | "C:\Users\admin\AppData\Roaming\sysdata.exe" |
| 2052 | sysnord.exe | NuclearBomb.exe | "C:\Users\admin\AppData\Roaming\sysnord.exe" |
| 2096 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 2312 | cmd.exe | defconhost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 2364 | $99defconhost.exe | explorer.exe | C:\Users\admin\Documents\$99defconhost.exe |
| 2368 | cmd.exe | defconhost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 2424 | sysdata.exe | sysdata.exe | "C:\Users\admin\AppData\Roaming\sysdata.exe" |
| 2460 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 2496 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 2564 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 2684 | defconhost.exe | svchost.exe | "C:\Users\admin\AppData\Roaming\defconhost.exe" |
| 2748 | syconbs.exe | NuclearBomb.exe | "C:\Users\admin\AppData\Roaming\syconbs.exe" |
| 2824 | sysdata.exe | YZIOGEUL.exe | "C:\Users\admin\AppData\Roaming\sysdata.exe" |
| 2844 | cmd.exe | defconhost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 3232 | sysapi.exe | NuclearBomb.exe | "C:\Users\admin\AppData\Roaming\sysapi.exe" |
| 3404 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 3700 | reg.exe | cmd.exe | reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 4220 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 4636 | svchost.exe | explorer.exe | C:\Users\admin\Pictures\svchost.exe |
| 4724 | sysnord.exe | YZIOGEUL.exe | "C:\Users\admin\AppData\Roaming\sysnord.exe" |
| 5336 | syconbs.exe | YZIOGEUL.exe | "C:\Users\admin\AppData\Roaming\syconbs.exe" |
| 5468 | sysapi.exe | YZIOGEUL.exe | "C:\Users\admin\AppData\Roaming\sysapi.exe" |
| 5888 | cmd.exe | defconhost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 6500 | sibpoei.exe | YZIOGEUL.exe | "C:\Users\admin\AppData\Roaming\sibpoei.exe" |
| 6544 | sysapi.exe | file.exe | "C:\Users\admin\AppData\Roaming\sysapi.exe" |
| 6628 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 7048 | syconbs.tmp | syconbs.exe | "C:\Users\admin\AppData\Local\Temp\is-WDHYAEV6Y7.tmp\syconbs.tmp" /SL5="$F03CE,4789012,963584,C:\Users\admin\AppData\Roaming\syconbs.exe" |
| 7104 | sysdata.exe | NuclearBomb.exe | "C:\Users\admin\AppData\Roaming\sysdata.exe" |
| 7284 | sysrtxc.exe | file.exe | "C:\Users\admin\AppData\Roaming\sysrtxc.exe" |
| 7392 | cmd.exe | defconhost.exe | /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "$99defconhost.exe" /t REG_SZ /d "C:\Users\admin\Documents\$99defconhost.exe" /f |
| 7464 | sysdata.exe | sysdata.exe | "C:\Users\admin\AppData\Roaming\sysdata.exe" |
| 7660 | slui.exe | svchost.exe | C:\WINDOWS\System32\slui.exe -Embedding |
| 7684 | defconhost.exe | YZIOGEUL.exe | "C:\Users\admin\AppData\Roaming\defconhost.exe" |
| 7704 | defconhost.exe | file.exe | "C:\Users\admin\AppData\Roaming\defconhost.exe" |
| 7812 | seqgg.exe | explorer.exe | C:\ProgramData\seqgg.exe |
| 7864 | sysrtxc.exe | NuclearBomb.exe | "C:\Users\admin\AppData\Roaming\sysrtxc.exe" |
| 7932 | defconhost.exe | NuclearBomb.exe | "C:\Users\admin\AppData\Roaming\defconhost.exe" |
| 8144 | file.exe | explorer.exe | "C:\Users\admin\AppData\Local\Temp\file.exe" |
| 8168 | syconbs.tmp | syconbs.exe | "C:\Users\admin\AppData\Local\Temp\is-P4AG0Y6SAW.tmp\syconbs.tmp" /SL5="$D0062,4789012,963584,C:\Users\admin\AppData\Roaming\syconbs.exe" |
| 8284 | sysrtxc.exe | YZIOGEUL.exe | "C:\Users\admin\AppData\Roaming\sysrtxc.exe" |
| 8296 | NuclearBomb.exe | defconhost.exe | "C:\Users\admin\AppData\Local\Temp\10002320101\NuclearBomb.exe" |
| 8300 | syconbs.exe | file.exe | "C:\Users\admin\AppData\Roaming\syconbs.exe" |
| 8352 | sysnord.exe | file.exe | "C:\Users\admin\AppData\Roaming\sysnord.exe" |
| 8456 | sibpoei.exe | file.exe | "C:\Users\admin\AppData\Roaming\sibpoei.exe" |
| 8572 | defconhost.exe | svchost.exe | "C:\Users\admin\AppData\Roaming\defconhost.exe" |
| 8788 | YZIOGEUL.exe | seqgg.exe | "C:\Users\admin\AppData\Local\Temp\YZIOGEUL.exe" |
| 8892 | seqgg.exe | sysnord.exe | "C:\ProgramData\seqgg.exe" |
| 9032 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |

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
