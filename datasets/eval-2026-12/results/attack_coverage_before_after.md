# Độ phủ ATT&CK: trước và sau khi ánh xạ thêm chữ ký hành vi

- Trước: `multi_sandbox.json` (chạy 2026-12-08 02:46 UTC, commit `ff993a9`).
- Sau: `multi_sandbox-attack-signatures.json` (chạy 2026-12-08, commit `c06605b`). Cùng 10 ca, cùng sandbox trên
  VirusTotal, tra cứu tình báo mạng bật như lần trước.

Lệnh chạy và lệnh dựng bảng:

```
python scripts/multi_sandbox_eval.py --name multi_sandbox-attack-signatures
python scripts/attack_coverage_before_after.py datasets/eval-2026-12/results/multi_sandbox.json datasets/eval-2026-12/results/multi_sandbox-attack-signatures.json
```

Trong lần chạy, phía VirusTotal được ghi lại: 0/60 báo cáo sandbox có kỹ thuật chỉ đến từ ánh xạ chữ ký mới, nên tham
chiếu (≥2 sandbox khác cùng thấy) không đổi vì thay đổi này.

## Bảng

| Chiều (gộp 9 ca cùng tệp) | Được xác nhận: trước → sau | Độ phủ: trước → sau |
|---|---|---|
| Họ mã độc | 77.8% (7/9) → 77.8% (7/9) | 100.0% (3/3) → 100.0% (3/3) |
| Đích mạng đáng ngờ | 82.9% (131/158) → 82.9% (131/158) | 95.2% (118/124) → 95.2% (118/124) |
| C2 (cấu hình hoặc nguồn tình báo) | 91.7% (11/12) → 91.7% (11/12) | 100.0% (8/8) → 100.0% (8/8) |
| Tệp thả ra (SHA256) | 20.1% (137/683) → 20.1% (137/683) | 98.7% (78/79) → 98.7% (78/79) |
| Kỹ thuật ATT&CK (mức kỹ thuật cha) | 63.0% (17/27) → 55.6% (35/63) | 15.2% (12/79) → 34.2% (27/79) |
| Nhóm tác động | 76.9% (20/26) → 76.9% (20/26) | 90.9% (20/22) → 90.9% (20/22) |
| Chung | 35.3% (323/915) → 35.9% (341/951) | 75.9% (239/315) → 80.6% (254/315) |

Trước:
- Tìm ra (≥2 sandbox khác cũng thấy): T1082 (7), T1547 (4), T1036 (1)
- Còn sót: T1027 (7), T1057 (7), T1071 (6), T1083 (5), T1112 (5), T1497 (5), T1012 (4), T1036 (3), T1055 (3), T1129 (3), T1564 (3), T1005 (2), T1059 (2), T1119 (2), T1010 (1), T1033 (1), T1045 (1), T1063 (1), T1070 (1), T1082 (1), T1095 (1), T1105 (1), T1552 (1), T1562 (1)
- Chỉ dự án thấy: T1113 (4), T1053 (3), T1555 (3)
Sau:
- Tìm ra (≥2 sandbox khác cũng thấy): T1082 (7), T1012 (4), T1112 (4), T1547 (4), T1055 (3), T1027 (2), T1036 (1), T1059 (1), T1497 (1)
- Còn sót: T1057 (7), T1071 (6), T1027 (5), T1083 (5), T1497 (4), T1036 (3), T1129 (3), T1564 (3), T1005 (2), T1119 (2), T1010 (1), T1033 (1), T1045 (1), T1059 (1), T1063 (1), T1070 (1), T1082 (1), T1095 (1), T1105 (1), T1112 (1), T1552 (1), T1562 (1)
- Chỉ dự án thấy: T1614 (8), T1016 (6), T1113 (4), T1012 (3), T1053 (3), T1555 (3), T1497 (1)

Số trong ngoặc sau mã kỹ thuật là số ca. "Chỉ dự án thấy": không sandbox nào khác trên VirusTotal gắn kỹ thuật đó.

## Trên 2 ca có nhãn (chỉ luật)

ATT&CK precision 66,7% → 71,4% (15/21), recall 40,0% → 75,0% (15/20). Trước: `comparison-severity-anchor.json`
(cấu hình chỉ luật); sau: `comparison-attack-signatures-rules.json`.

Đọc kèm mục 5.8 của `docs/EXPERIMENT_2026-12.md`: danh sách chữ ký được chọn sau khi xem kỹ thuật bị sót trên chính
các ca này.
