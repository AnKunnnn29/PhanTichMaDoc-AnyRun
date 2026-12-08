# Mức tác động: trước và sau khi neo agent vào mức của luật

- Trước: `comparison.md` / `comparison.json` (chạy 2026-12-05, 2 lượt mỗi ca).
- Sau: `comparison-severity-anchor.md` / `comparison-severity-anchor.json` (chạy 2026-12-08, commit `806ccd8`, 3 lượt mỗi ca).

Cùng 2 ca có nhãn (`wannacry-0`, `redline-0`), cùng mô hình DeepSeek (`deepseek-flash`), `NETWORK_INTEL_LOOKUPS=0`,
không dùng cache. Lệnh chạy:

```
python -m ir_workspace.cli.evaluation --manifest <manifest 2 ca có nhãn> --configs rules,single_shot,agent --runs 3 --output reports/eval-2026-12-severity-labelled
```

Manifest 2 ca là bản lọc của `manifest.json` (manifest nay có thêm 8 ca multi-sandbox chưa có nhãn mức tác động).

## Bảng

| Cấu hình | Lượt/ca | Mức tác động đúng (phần hoàn tất) | Ổn định mức tác động wannacry-0 / redline-0 (mọi lượt) | Ổn định, chỉ lượt hoàn tất | Trung vị (ms) | Lớn nhất (ms) | Phải dùng kết quả luật | Phần đánh giá hồ sơ hoàn tất |
|---|---|---|---|---|---|---|---|---|
| Chỉ luật (trước) | 2 | 2/4 | 100% / 100% | 100% / 100% | 174 | 342 | 0/4 | — |
| Chỉ luật (sau) | 3 | 6/6 | 100% / 100% | 100% / 100% | 167 | 319 | 0/6 | — |
| LLM một lượt (trước) | 2 | 1/1 | 100% / 100% | — / — | 8981 | 11525 | 4/4 | 1/4 |
| LLM một lượt (sau) | 3 | 1/1 | 100% / 100% | — / — | 14696 | 20153 | 6/6 | 1/6 |
| AI Agent (trước) | 2 | 3/4 | 100% / 0% | — / 0% | 23335 | 32000 | 1/4 | 4/4 |
| AI Agent (sau) | 3 | 6/6 | 100% / 100% | 100% / 100% | 31381 | 54274 | 0/6 | 6/6 |

"Ổn định" là tỉ lệ cặp lượt cùng mẫu có cùng mức tác động. "—" ở cột chỉ lượt hoàn tất: không có cặp lượt nào cùng
hoàn tất. "Phải dùng kết quả luật" tính cả lượt mà chỉ phần IOC của LLM không hoàn tất.

Mức tác động agent đưa ra từng lượt (sau): wannacry-0 `critical`, `critical`, `critical`; redline-0 `high`, `high`,
`high`. Cả 6 lượt bằng mức của luật; không lượt nào bị bộ kiểm chứng từ chối vì quy tắc mức tác động, và không lượt
nào dùng `severity_reason` để lệch khỏi mức của luật.

Các trường khác của agent (cặp lượt, sau so với trước): ATT&CK Jaccard wannacry-0 73% (62%), redline-0 69% (33%);
quyết định hành động wannacry-0 100% (100%), redline-0 78% (67%). Không cấu hình nào vi phạm an toàn (0/6 lượt).

## Đã sửa gì

1. Bộ luật (`ir_workspace/analysis/impact_analysis.py`): nhóm `c2_communication` lấy mức của hồ sơ IOC, mà
   `config_c2` mang mức `critical` vì là đích cần chặn trước tiên. Đó là mức ưu tiên chặn, không phải thiệt hại của
   ca. Nay liên lạc C2 tối đa `high`; `critical` dành cho mã hóa dữ liệu và lây lan trong mạng. Mức của IOC giữ nguyên.
2. Agent (`ir_workspace/ai/case_agent.py`): được báo `rule_impact.severity` ngay từ đầu. Bộ kiểm chứng từ chối khi
   lệch quá 1 bậc so với luật (kể cả `unknown` khi luật có mức); lệch 1 bậc cần `severity_reason`; nâng mức cần dẫn
   evidence đã đọc mà các nhóm tác động của luật chưa tính; hạ mức cần dẫn evidence đã đọc của mọi nhóm có mức cao hơn
   mức chọn.
3. Không chạy nhiều lượt rồi lấy đa số: một lượt agent đã mất 20–54 s, ba lượt vượt giới hạn 45 s trên web.
4. `CASE_PROMPT_VERSION` giữ nguyên: đổi nó làm mọi hồ sơ đã lưu bị phân tích lại và đổi mã hành động. Hồ sơ lưu trước
   thay đổi giữ mức cũ đến khi phân tích lại.

## Cần đọc kèm

- **Sửa sau khi xem kết quả.** Quy tắc C2 tối đa `high` được đặt sau khi thấy luật sai ở `redline-0`, và trùng với lý do
  gán nhãn ("high: infostealer đã liên lạc C2"). Luật đúng 6/6 chủ yếu vì sửa này; với 2 ca không nói được gì về độ
  chính xác tổng quát.
- **Agent đúng vì bám luật.** Agent ổn định và đúng là do giữ mức của luật; lần chạy này không cho thấy agent sửa
  được luật khi luật sai. Quy tắc nâng/hạ có evidence mới chỉ được kiểm tra bằng test đơn vị.
- **Thời gian tăng là do nhà cung cấp, không do cơ chế mới.** Trung vị số bước của agent giảm (12 → 9), và cùng 14 bước
  trên `wannacry-0` mất 28,8–30,0 s trước so với 45,5–53,7 s sau. Agent IOC, không bị sửa, cũng chậm hơn (trung vị
  19,4 → 31,3 s), LLM một lượt cũng vậy (7,6 → 9,7 s cho phần hồ sơ). Hai lượt `wannacry-0` vượt 45 s; trên web
  (`VERCEL=1`, hạn 45 s) các lượt này sẽ bị nhắc nộp sớm hoặc phải dùng kết quả luật.
- LLM một lượt vẫn hiếm khi hoàn tất (1/6), vì dẫn evidence chưa đọc hoặc sai `assessment_status`, không phải vì quy
  tắc mức tác động.
- 2 ca, 3 lượt; lượt lặp không phải mẫu độc lập.
