# Ước lượng số lượt gọi mô hình sau khi nạp sẵn dữ liệu

Từ lần chạy đã lưu `reports/eval-2026-12-10cases-llm`, không gọi mô hình. Giây sau khi sửa là ước lượng: thời gian đã đo nhân với tỉ lệ số lượt gọi trên đường tới hạn, coi mọi lượt gọi tốn như nhau.

Nhóm IOC chạy song song: 8 trước, 15 sau.

Ca vượt 45 s: 3/10 trước, ước lượng 0/10 sau.

| Ca | Đo (s) | IOC: lượt gọi | IOC: lượt gọi trên đường tới hạn | Agent hồ sơ: lượt gọi | Ước lượng sau (s) |
|---|---|---|---|---|---|
| wannacry-0 | 59.5 | 49 → 38 | 10 → 6 | 12 → 5 | 35.6 |
| redline-0 | 36.6 | 18 → 13 | 4 → 4 | 14 → 7 | 24.6 |
| emotet-6 | 36.2 | 17 → 13 | 5 → 5 | 14 → 8 | 21.1 |
| emotet-7 | 41.1 | 20 → 14 | 5 → 4 | 12 → 6 | 32.9 |
| emotet-8 | 29.7 | 29 → 19 | 5 → 4 | 13 → 9 | 20.5 |
| redline-6 | 24.3 | 24 → 15 | 5 → 4 | 9 → 3 | 19.5 |
| redline-7 | 46.2 | 32 → 23 | 5 → 3 | 11 → 5 | 27.6 |
| redline-8 | 33.5 | 34 → 18 | 6 → 3 | 10 → 3 | 16.7 |
| redline-9 | 55.1 | 39 → 30 | 7 → 5 | 12 → 6 | 39.3 |
| redline-10 | 35.8 | 29 → 29 | 5 → 5 | 7 → 2 | 35.7 |
