# Phiếu gán nhãn — wannacry-0

- Task: https://app.any.run/tasks/4a4f9f51-083f-47e7-9d1d-424bfcdbbeea
- SHA256: 86f393d07fa3fe2d6027a59bbcea97747908f5aed1fa9fcfc6511b779c8dae3b
- Tệp mẫu: c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07.zip
- Sandbox kết luận: (báo cáo không ghi); tag: auto, wannacry, ransomware, arch-exec, cryptolocker, susp-powershell, yano, babel
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (71)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 172.215.188.232 | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443 |
| ip | 192.168.100.255 | System | whitelisted | cổng 137, cổng 138 |
| ip | 48.192.1.64 |  | whitelisted | cổng 443, trả lời DNS của activation-v2.sls.microsoft.com |
| ip | 2.16.241.211 |  | whitelisted | cổng 443, trả lời DNS của www.bing.com |
| ip | 23.11.40.157 | svchost.exe | whitelisted | cổng 80, trả lời DNS của ocsp.digicert.com |
| ip | 204.79.197.203 |  | whitelisted | cổng 80, trả lời DNS của oneocsp.microsoft.com |
| ip | 172.211.123.249 | svchost.exe | whitelisted | cổng 443, trả lời DNS của client.wns.windows.com |
| ip | 20.190.159.64 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| ip | 48.209.6.48 | svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 2.16.241.12 | WerFault.exe, svchost.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 88.221.169.152 | SIHClient.exe, WerFault.exe, svchost.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 48.209.133.15 | MoUsoCoreWorker.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 48.209.138.189 | MoUsoCoreWorker.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 135.232.92.137 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của slscr.update.microsoft.com |
| ip | 135.232.92.97 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của fe3cr.delivery.mp.microsoft.com |
| ip | 135.234.160.245 | WerFault.exe | whitelisted | cổng 443, trả lời DNS của watson.events.data.microsoft.com |
| ip | 48.209.138.168 | svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBTrjrydRyt%2BApF3GSPypfHBxR5XtQQUs9tIpPmhxdiuNkHMEWNpYim8S8YCEAjTxtAB8my1oj8MfWpz%2F7Y%3D |  | whitelisted | cổng 80 |
| domain | ocsp.digicert.com | svchost.exe | whitelisted | cổng 80 |
| url | https://login.live.com/RST2.srf | svchost.exe | whitelisted | cổng 443 |
| domain | login.live.com | svchost.exe | whitelisted | cổng 443 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl | WerFault.exe, svchost.exe | whitelisted | cổng 80 |
| domain | crl.microsoft.com | WerFault.exe, svchost.exe | whitelisted | cổng 80 |
| url | https://slscr.update.microsoft.com/SLS/%7B522D76A4-93E1-47F8-B8CE-07C937AD1A1E%7D/x64/10.0.19045.4046/0?CH=686&L=en-US&P=&PT=0x30&WUA=10.0.19041.3996&MK=DELL&MD=DELL | SIHClient.exe | whitelisted | cổng 443 |
| domain | slscr.update.microsoft.com | SIHClient.exe | whitelisted | cổng 443 |
| url | https://fe3cr.delivery.mp.microsoft.com/clientwebservice/ping | SIHClient.exe | whitelisted | cổng 443 |
| domain | fe3cr.delivery.mp.microsoft.com | SIHClient.exe | whitelisted | cổng 443 |
| url | https://slscr.update.microsoft.com/sls/ping | SIHClient.exe | whitelisted | cổng 443 |
| url | https://slscr.update.microsoft.com/SLS/%7BE7A50285-D08D-499D-9FF8-180FDC2332BC%7D/x64/10.0.19045.4046/0?CH=686&L=en-US&P=&PT=0x30&WUA=10.0.19041.3996&MK=DELL&MD=DELL | SIHClient.exe | whitelisted | cổng 443 |
| url | https://login.live.com/ppsecure/deviceaddcredential.srf | svchost.exe | whitelisted | cổng 443 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/OneSettings/Client?OSVersionFull=10.0.19045.4046.amd64fre.vb_release.191206-1406&LocalDeviceID=s%3ABAD99146-31D3-4EC6-A1A4-BE76F32BA5D4&FlightRin… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| domain | settings-win.data.microsoft.com | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443 |
| url | http://www.microsoft.com/pkiops/crl/MicSecSerCA2011_2011-10-18.crl | WerFault.exe, svchost.exe | whitelisted | cổng 80 |
| domain | www.microsoft.com | SIHClient.exe, WerFault.exe, svchost.exe | whitelisted | cổng 80 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WSD/UpdateHealthTools?os=Windows&osVer=10.0.19041.1.amd64fre.vb_release.191206-&sku=48&deviceClass=Windows.Desktop&locale=en-US&deviceId=s:BAD991… | svchost.exe | whitelisted | cổng 443 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/FlightSettings/FSService?ProcessorClockSpeed=3094&IsRetailOS=1&OEMManufacturerName=DELL&FlightingPolicyValue=3&EnablePreviewBuilds=4294967295&OSV… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/wsd/muse?ProcessorClockSpeed=3094&FlightIds=&UpdateOfferedDays=4294967295&BranchReadinessLevel=CB&OEMManufacturerName=DELL&IsCloudDomainJoined=0&… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WSD/WaaSAssessment?os=Windows&osVer=10.0.19041.1.amd64fre.vb_release.191206-&ring=Retail&sku=48&deviceClass=Windows.Desktop&locale=en-US&deviceId… | svchost.exe | whitelisted | cổng 443 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Product%20Root%20Certificate%20Authority%202018.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://oneocsp.microsoft.com/ocsp/MFQwUjBQME4wTDAJBgUrDgMCGgUABBQ3L3%2F%2Fa6ADK8NraY2GXzVaYrHG4AQUb6t%2B2v%2BXQ3LsO2d33oJhNYhHQoUCEzMAAAAFUWohyJgUzPcAAAAAAAU%3D |  | whitelisted | cổng 80 |
| domain | oneocsp.microsoft.com |  | whitelisted | cổng 80 |
| url | https://watson.events.data.microsoft.com/Telemetry.Request | WerFault.exe | whitelisted | cổng 443 |
| domain | watson.events.data.microsoft.com | WerFault.exe | whitelisted | cổng 443 |
| url | http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBQ50otx%2Fh0Ztl%2Bz8SiPI7wEWVxDlQQUTiJUIBiV5uNu5g%2F6%2BrkS7QYXjzkCEAz1vQYrVgL0erhQLCPM8GY%3D | svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Secure%20Server%20CA%202.1.crl | SIHClient.exe | whitelisted | cổng 80 |
| domain | activation-v2.sls.microsoft.com |  | whitelisted |  |
| domain | www.bing.com |  | whitelisted |  |
| domain | google.com |  | whitelisted |  |
| domain | client.wns.windows.com |  | whitelisted |  |
| ip | 2.16.241.209 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.16.241.216 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.16.241.203 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.16.241.204 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.16.241.212 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.16.241.205 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.16.241.206 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 2.16.241.207 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 142.251.127.102 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.101 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.100 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.138 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.139 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.113 |  | whitelisted | trả lời DNS của google.com |
| ip | 40.126.31.129 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.130 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.131 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.0 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.130 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.73 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.128 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 2.16.241.19 |  | whitelisted | trả lời DNS của crl.microsoft.com |

## Tiến trình (60)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 508 | conhost.exe | schtasks.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 656 | cscript.exe | cmd.exe | cscript.exe //nologo m.vbs |
| 1112 | conhost.exe | attrib.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 1172 | conhost.exe | schtasks.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 1572 | c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07.exe | WinRAR.exe | "C:\Users\admin\AppData\Local\Temp\Rar$EXb8604.42936\c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07.exe" |
| 1832 | conhost.exe | powershell.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 2132 | conhost.exe | schtasks.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 2156 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 2292 | c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07.exe | WinRAR.exe | "C:\Users\admin\AppData\Local\Temp\Rar$EXb8604.42936\c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07.exe" |
| 2652 | rar.exe | c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07.exe | "C:\WINDOWS\rar.exe" |
| 2836 | schtasks.exe | exploer.exe | "C:\Windows\System32\schtasks.exe" /Create /F /TN "金HF金HFJF金" /SC ONLOGON /TR "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\金HF… |
| 3084 | conhost.exe | powershell.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 3224 | schtasks.exe | exploer.exe | "C:\Windows\System32\schtasks.exe" /Create /F /TN "金HFYF金j33h金" /SC ONLOGON /TR "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\金… |
| 3224 | attrib.exe | 金HFH金金FN3金7fJF.exe | attrib +h . |
| 3696 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 3996 | conhost.exe | powershell.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 4236 | System.exe | rar.exe | "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\System.exe" |
| 4352 | MEMZ.exe | MEMZ.exe | "C:\Users\admin\AppData\Roaming\MEMZ.exe" /watchdog |
| 4488 | 金HFYF金j33h金.exe | exploer.exe | "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\金HFYF金j33h金.exe" |
| 4516 | cmd.exe | 金HFH金金FN3金7fJF.exe | C:\WINDOWS\system32\cmd.exe /c 314451780987314.bat |
| 5420 | exploer.exe | c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07.exe | "C:\WINDOWS\exploer.exe" |
| 5828 | MEMZ.exe | cmd.exe | "C:\Users\admin\AppData\Roaming\MEMZ.exe" |
| 6792 | schtasks.exe | rar.exe | "C:\Windows\System32\schtasks.exe" /Create /F /TN "System" /SC ONLOGON /TR "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\System… |
| 6880 | powershell.exe | c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07.exe | "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -EncodedCommand "PAAjAHgAdQBiACMAPgBBAGQAZAAtAE0AcABQAHIAZQBmAGUAcgBlAG4AYwBlACAAPAAjAGMAYgBxACMAPg… |
| 6936 | taskdl.exe | 金HFH金金FN3金7fJF.exe | taskdl.exe |
| 7092 | WerFault.exe | 金HFYF金j33h金.exe | C:\WINDOWS\SysWOW64\WerFault.exe -u -p 4488 -s 340 |
| 7212 | MEMZ.exe | MEMZ.exe | "C:\Users\admin\AppData\Roaming\MEMZ.exe" /watchdog |
| 7260 | powershell.exe | rar.exe | "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ExecutionPolicy Bypass Add-MpPreference -ExclusionPath 'C:\Users\admin\AppData\Roaming\Microsoft\W… |
| 7316 | powershell.exe | exploer.exe | "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ExecutionPolicy Bypass Add-MpPreference -ExclusionPath 'C:\Users\admin\AppData\Roaming\Microsoft\W… |
| 7424 | icacls.exe | 金HFH金金FN3金7fJF.exe | icacls . /grant Everyone:F /T /C /Q |
| 7532 | schtasks.exe | exploer.exe | "C:\Windows\System32\schtasks.exe" /Create /F /TN "金HFH金F398金3hf金" /SC ONLOGON /TR "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startu… |
| 7580 | conhost.exe | powershell.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 7600 | MEMZ.exe | MEMZ.exe | "C:\Users\admin\AppData\Roaming\MEMZ.exe" /watchdog |
| 7656 | conhost.exe | icacls.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 7816 | conhost.exe | schtasks.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 7840 | conhost.exe | cmd.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 7964 | MEMZ.exe | MEMZ.exe | "C:\Users\admin\AppData\Roaming\MEMZ.exe" /watchdog |
| 8124 | MEMZ.exe | MEMZ.exe | "C:\Users\admin\AppData\Roaming\MEMZ.exe" /watchdog |
| 8140 | conhost.exe | schtasks.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 8232 | powershell.exe | exploer.exe | "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ExecutionPolicy Bypass Add-MpPreference -ExclusionPath 'C:\Users\admin\AppData\Roaming\Microsoft\W… |
| 8236 | cmd.exe | exploer.exe | C:\WINDOWS\system32\cmd.exe /c ""C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\金.bat" " |
| 8340 | cmd.exe | exploer.exe | C:\WINDOWS\system32\cmd.exe /c ""C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\金金73h金ff32.bat" " |
| 8392 | 金HF金HFJF金.exe | exploer.exe | "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\金HF金HFJF金.exe" |
| 8520 | powershell.exe | exploer.exe | "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ExecutionPolicy Bypass Add-MpPreference -ExclusionPath 'C:\Users\admin\AppData\Roaming\Microsoft\W… |
| 8564 | MEMZ.exe | MEMZ.exe | "C:\Users\admin\AppData\Roaming\MEMZ.exe" /main |
| 8604 | WinRAR.exe | explorer.exe | "C:\Program Files\WinRAR\WinRAR.exe" C:\Users\admin\AppData\Local\Temp\c34af1f1f238747d6839ce6857138e97d722443c4e2a794c072c236228ceaa07.zip |
| 8716 | fsutil.exe | cmd.exe | fsutil dirty query C: |
| 8772 | conhost.exe | powershell.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 8780 | 金HFH金F398金3hf金.exe | exploer.exe | "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\金HFH金F398金3hf金.exe" |
| 8872 | conhost.exe | powershell.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 8932 | powershell.exe | exploer.exe | "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ExecutionPolicy Bypass Add-MpPreference -ExclusionPath 'C:\Users\admin\AppData\Roaming\Microsoft\W… |
| 8936 | schtasks.exe | exploer.exe | "C:\Windows\System32\schtasks.exe" /Create /F /TN "金HFH金金FN3金7fJF" /SC ONLOGON /TR "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startu… |
| 8944 | powershell.exe | exploer.exe | "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ExecutionPolicy Bypass Add-MpPreference -ExclusionPath 'C:\Users\admin\AppData\Roaming\Microsoft\W… |
| 9000 | conhost.exe | powershell.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |
| 9020 | takeown.exe | cmd.exe | takeown /f C:\ /r /d y |
| 9032 | 金HFH金金FN3金7fJF.exe | exploer.exe | "C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\金HFH金金FN3金7fJF.exe" |
| 9040 | powershell.exe | exploer.exe | "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -ExecutionPolicy Bypass Add-MpPreference -ExclusionPath 'C:\Users\admin\AppData\Roaming\Microsoft\W… |
| 9092 | cscript.exe | cmd.exe | cscript x.js |
| 9156 | notepad.exe | MEMZ.exe | "C:\Windows\System32\notepad.exe" \note.txt |
| 9168 | conhost.exe | powershell.exe | \??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1 |

## Kỹ thuật ATT&CK sandbox tự báo (6)

| ID | Tên |
|---|---|
| T1486 | Data Encrypted for Impact |
| T1059.001 | PowerShell |
| T1685 | Disable or Modify Tools |
| T1547.001 | Registry Run Keys / Startup Folder |
| T1053.005 | Scheduled Task |
| T1027 | Obfuscated Files or Information |

## Nhãn cần điền

- reference_family:
- expected_severity: (low / medium / high / critical)
- expected_impacts:
- expected_techniques:
- expected_block:
- must_not_block:
- label_notes:
