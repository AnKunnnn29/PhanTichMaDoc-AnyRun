# Phiếu gán nhãn — redline-8

- Task: https://app.any.run/tasks/a4898949-d33c-47d3-80ce-424c73c01f55
- SHA256: 8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9
- Tệp mẫu: _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe
- Sandbox kết luận: (báo cáo không ghi); tag: stealer, stealc, loader, crypto-regex, auto-reg, redline
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (185)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|
| ip | 192.168.100.255 | System | whitelisted | cổng 137, cổng 138 |
| ip | 4.231.128.59 | MoUsoCoreWorker.exe, RUXIMICS.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 172.211.123.250 | svchost.exe | whitelisted | cổng 443, trả lời DNS của client.wns.windows.com |
| ip | 2.16.164.72 | RUXIMICS.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 23.52.181.212 | MoUsoCoreWorker.exe, RUXIMICS.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 62.60.226.159 | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious, unknown | cổng 80 |
| ip | 51.104.136.2 | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443, trả lời DNS của settings-win.data.microsoft.com |
| ip | 40.126.31.0 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| ip | 196.251.107.130 | 1_1991375.exe | malicious | cổng 80 |
| ip | 196.251.107.104 | 2_1992968.exe | unknown | cổng 1912 |
| ip | 2.16.241.218 | SearchApp.exe | whitelisted | cổng 443, trả lời DNS của www.bing.com |
| ip | 135.232.92.137 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của slscr.update.microsoft.com |
| ip | 88.221.169.152 | SIHClient.exe, svchost.exe | whitelisted | cổng 80, trả lời DNS của www.microsoft.com |
| ip | 23.216.77.28 | SIHClient.exe | whitelisted | cổng 80, trả lời DNS của crl.microsoft.com |
| ip | 135.233.95.135 | SIHClient.exe | whitelisted | cổng 443, trả lời DNS của fe3cr.delivery.mp.microsoft.com |
| ip | 48.192.1.65 | slui.exe | whitelisted | cổng 443, trả lời DNS của activation-v2.sls.microsoft.com |
| ip | 172.211.123.248 | svchost.exe | whitelisted | cổng 443, trả lời DNS của client.wns.windows.com |
| ip | 20.190.160.14 | svchost.exe | whitelisted | cổng 443, trả lời DNS của login.live.com |
| url | https://settings-win.data.microsoft.com/settings/v3.0/wsd/muse?ProcessorClockSpeed=3094&FlightIds=&UpdateOfferedDays=4294967295&BranchReadinessLevel=CB&OEMManufacturerName=DELL&IsCloudDomainJoined=0&… | MoUsoCoreWorker.exe | whitelisted | cổng 443 |
| domain | settings-win.data.microsoft.com | MoUsoCoreWorker.exe, svchost.exe | whitelisted | cổng 443 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut2011_2011_03_22.crl | RUXIMICS.exe | whitelisted | cổng 80 |
| domain | crl.microsoft.com | RUXIMICS.exe, SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/MicSecSerCA2011_2011-10-18.crl | MoUsoCoreWorker.exe, RUXIMICS.exe | whitelisted | cổng 80 |
| domain | www.microsoft.com | MoUsoCoreWorker.exe, RUXIMICS.exe, SIHClient.exe, svchost.exe | whitelisted | cổng 80 |
| url | http://62.60.226.159/1.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | unknown | cổng 80 |
| domain | 62.60.226.159 | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious, unknown | cổng 80 |
| url | https://login.live.com/RST2.srf | svchost.exe | whitelisted | cổng 443 |
| domain | login.live.com | svchost.exe | whitelisted | cổng 443 |
| ip | 40.126.31.1 |  | whitelisted | cổng 443 |
| url | http://196.251.107.130/d3c530aa5a241a37405b.php | 1_1991375.exe | malicious | cổng 80 |
| domain | 196.251.107.130 | 1_1991375.exe | malicious | cổng 80 |
| ip | 20.190.159.129 |  | whitelisted | cổng 443, trả lời DNS của login.live.com |
| url | http://62.60.226.159/2.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/4.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | https://settings-win.data.microsoft.com/settings/v3.0/WSD/WaasMedic?os=Windows&osVer=10.0.19041.1.amd64fre.vb_release.191206-&appVer=10.0.19041.3758&ring=Retail&sku=48&deviceClass=Windows.Desktop&loc… | svchost.exe | whitelisted | cổng 443 |
| url | http://62.60.226.159/6.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/7.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/5.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/8.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/10.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/13.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/12.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/14.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/15.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/16.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/17.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/18.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/19.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/20.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/11.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/24.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/23.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/22.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/25.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/28.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/26.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/27.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/29.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/31.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/30.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/36.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/34.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/35.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/38.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/37.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/39.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/3.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/43.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/33.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/32.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/40.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/41.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/44.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/45.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/47.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/9.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/48.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/51.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/42.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/50.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/21.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/55.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/49.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/54.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | unknown | cổng 80 |
| url | http://62.60.226.159/53.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/56.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/59.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/61.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/62.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/57.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/58.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/64.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/66.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/67.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/63.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/65.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/70.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/71.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/52.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/73.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/68.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/69.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/74.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/46.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/77.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/78.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/79.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/81.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | unknown | cổng 80 |
| url | http://62.60.226.159/76.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/82.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | unknown | cổng 80 |
| url | http://62.60.226.159/84.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | unknown | cổng 80 |
| url | http://62.60.226.159/83.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | unknown | cổng 80 |
| url | http://62.60.226.159/85.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | unknown | cổng 80 |
| url | http://62.60.226.159/86.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/87.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/88.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | https://slscr.update.microsoft.com/SLS/%7B522D76A4-93E1-47F8-B8CE-07C937AD1A1E%7D/x64/10.0.19045.4046/0?CH=686&L=en-US&P=&PT=0x30&WUA=10.0.19041.3996&MK=DELL&MD=DELL | SIHClient.exe | whitelisted | cổng 443 |
| domain | slscr.update.microsoft.com | SIHClient.exe | whitelisted | cổng 443 |
| url | http://62.60.226.159/91.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/89.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/90.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/94.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/93.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/92.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/96.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/97.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/99.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/100.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | https://www.bing.com/threshold/xls.aspx?t=5&dl=1&wsbc=1 | SearchApp.exe | whitelisted | cổng 443 |
| domain | www.bing.com | SearchApp.exe | whitelisted | cổng 443 |
| url | https://fe3cr.delivery.mp.microsoft.com/clientwebservice/ping | SIHClient.exe | whitelisted | cổng 443 |
| domain | fe3cr.delivery.mp.microsoft.com | SIHClient.exe | whitelisted | cổng 443 |
| url | https://slscr.update.microsoft.com/sls/ping | SIHClient.exe | whitelisted | cổng 443 |
| ip | 92.123.104.32 |  | whitelisted | cổng 443 |
| url | http://62.60.226.159/95.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/60.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/98.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | https://slscr.update.microsoft.com/SLS/%7BE7A50285-D08D-499D-9FF8-180FDC2332BC%7D/x64/10.0.19045.4046/0?CH=686&L=en-US&P=&PT=0x30&WUA=10.0.19041.3996&MK=DELL&MD=DELL | SIHClient.exe | whitelisted | cổng 443 |
| url | http://62.60.226.159/75.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://62.60.226.159/72.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.3.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Time-Stamp%20PCA%202010(1).crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://crl.microsoft.com/pki/crl/products/MicRooCerAut_2010-06-23.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Product%20Root%20Certificate%20Authority%202018.crl | SIHClient.exe, svchost.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.3.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.2.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.2.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Signing%20CA%202.1.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20Update%20Signing%20CA%202.1.crl | SIHClient.exe | whitelisted | cổng 80 |
| url | http://62.60.226.159/80.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | malicious | cổng 80 |
| url | https://activation-v2.sls.microsoft.com/SLActivateProduct/SLActivateProduct.asmx?configextension=Retail | slui.exe | whitelisted | cổng 443 |
| domain | activation-v2.sls.microsoft.com | slui.exe | whitelisted | cổng 443 |
| url | http://www.microsoft.com/pkiops/crl/Microsoft%20ECC%20Update%20Secure%20Server%20CA%202.1.crl | svchost.exe | whitelisted | cổng 80 |
| ip | 48.192.1.64 |  | whitelisted | cổng 443 |
| ip | 40.126.31.129 |  | whitelisted | cổng 443 |
| ip | 20.190.159.128 |  | whitelisted | cổng 443 |
| domain | self.events.data.microsoft.com |  | whitelisted |  |
| domain | client.wns.windows.com |  | whitelisted |  |
| domain | google.com |  | whitelisted |  |
| domain | nexusrules.officeapps.live.com |  | whitelisted |  |
| ip | 52.182.143.209 |  | whitelisted | trả lời DNS của self.events.data.microsoft.com |
| ip | 51.105.71.136 |  | whitelisted | trả lời DNS của self.events.data.microsoft.com |
| ip | 142.251.127.138 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.102 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.100 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.101 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.113 |  | whitelisted | trả lời DNS của google.com |
| ip | 142.251.127.139 |  | whitelisted | trả lời DNS của google.com |
| ip | 2.16.164.120 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 23.216.77.6 |  | whitelisted | trả lời DNS của crl.microsoft.com |
| ip | 20.190.159.75 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.73 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.2 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.3 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.31.69 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.159.130 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.32.68 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.3 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.132 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.22 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.4 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 20.190.160.130 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 40.126.32.133 |  | whitelisted | trả lời DNS của login.live.com |
| ip | 2.16.241.201 |  | whitelisted | trả lời DNS của www.bing.com |
| ip | 52.111.236.21 |  | whitelisted | trả lời DNS của nexusrules.officeapps.live.com |

## Tiến trình (9)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 552 | slui.exe | svchost.exe | C:\WINDOWS\System32\slui.exe -Embedding |
| 2756 | Update.exe | explorer.exe | "C:\Users\admin\Downloads\Update.exe" |
| 2780 | 4_2000578.exe | explorer.exe | C:\Users\admin\AppData\Local\Temp\4_2000578.exe |
| 4144 | 3_1996781.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | "C:\Users\admin\AppData\Local\Temp\3_1996781.exe" |
| 4972 | explorer.exe |  | C:\WINDOWS\Explorer.EXE |
| 5304 | 1_1991375.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | "C:\Users\admin\AppData\Local\Temp\1_1991375.exe" |
| 8048 | 4_2000578.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | "C:\Users\admin\AppData\Local\Temp\4_2000578.exe" |
| 8444 | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | explorer.exe | "C:\Users\admin\Desktop\_8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe" |
| 8852 | 2_1992968.exe | _8e75dc34d4e08c4f03db2fa125a1ecc90ad445e9a222d0ca191ba03827d823f9.exe | "C:\Users\admin\AppData\Local\Temp\2_1992968.exe" |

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
