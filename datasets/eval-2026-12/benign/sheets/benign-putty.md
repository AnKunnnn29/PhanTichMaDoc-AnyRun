# Phiếu gán nhãn — benign-putty

- Task: https://www.virustotal.com/gui/file/2213ebacf962b709411d654a40087508a694756bc4e41c5a1c24ad86596b2511/behavior
- SHA256: 2213ebacf962b709411d654a40087508a694756bc4e41c5a1c24ad86596b2511
- Tệp mẫu: putty-64bit-0.85-installer.msi
- Sandbox kết luận: (báo cáo không ghi); tag: (không có)
- Phiếu chỉ chép lại dữ liệu sandbox. Mọi quyết định do người gán nhãn điền ở mục cuối.

## Đích mạng (0)

| Loại | Giá trị | Tiến trình | Uy tín sandbox ghi | Liên quan |
|---|---|---|---|---|

## Tiến trình (4)

| PID | Tên | Tiến trình cha | Dòng lệnh |
|---|---|---|---|
| 2648 | msiexec.exe |  | %windir%\system32\msiexec.exe /V |
| 2844 | wmiprvse.exe |  | %windir%\system32\wbem\wmiprvse.exe |
| 2520 | msiexec.exe |  | msiexec.exe /i %TEMP%\putty-64bit-0.msi |
| 2800 | wmiadap.exe |  | wmiadap.exe /F /T /R |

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
