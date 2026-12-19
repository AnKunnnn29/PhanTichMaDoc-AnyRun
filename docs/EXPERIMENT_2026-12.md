# Thực nghiệm 12/2026: AI Agent so với luật và LLM một lượt

Ngày chạy: 2026-12-05. Ảnh chụp từng bước ở `docs/screenshots/eval-2026-12/`.
Ảnh 01–14 là output dòng lệnh dựng thành ảnh; ảnh 15–22 chụp giao diện web của ứng dụng (Chrome headless) khi mở đúng kết quả agent lượt 1 đã chấm rubric: Kết quả phân tích, Kế hoạch khắc phục, Bằng chứng nguồn, IOC & SIEM.
Ảnh 23–30 chụp chính task Any.Run (tài khoản Free, trình duyệt tích hợp) để đối chiếu nhãn: kết nối của RedLine tới C2 `185.173.38.57:80`; cây tiến trình WannaCry (schtasks ONLOGON, loại trừ Defender, attrib +h, icacls Everyone:F, taskdl); 28 kết nối của WannaCry đều là hạ tầng hợp lệ; Key findings của hai ca. Cửa sổ cấu hình mã độc không mở được trong gói Free.

## 1. Câu hỏi

Trên báo cáo sandbox thật, có nhãn độc lập với chương trình, AI Agent ra quyết định tốt hơn hay kém hơn
(a) bộ luật dùng chung và (b) cùng mô hình gọi một lượt? Quyết định được chấm gồm: mức tác động, kỹ thuật
ATT&CK, đích mạng cần chặn, và có chặn nhầm đích không được chặn hay không.

## 2. Bộ dữ liệu

| Ca | Nguồn | SHA256 mẫu | Evidence | Ghi chú |
|---|---|---|---|---|
| wannacry-0 | Any.Run task `4a4f9f51-083f-47e7-9d1d-424bfcdbbeea` | `86f393d0…` | 1335 | Tệp zip chứa nhiều mã độc: WannaCry, MEMZ và dropper |
| redline-0 | Any.Run task `4d6f6b46-fc90-40d9-ae47-55fe05b845b0` | `28c6a16b…` | 98 | RedLine, có cấu hình trích được (C2, botnet) |

Tiêu chí nhận một báo cáo (`ir_workspace/cli/build_dataset.py`): có ít nhất 20 evidence (bản tóm tắt công khai
chỉ có 2) và không trùng SHA256 với ca đã nhận. Nhật ký nhận/loại ở `datasets/eval-2026-12/collection_log.json`.

Thiết kế ban đầu là khoảng 12 ca. Bộ dữ liệu dừng ở 2 ca vì:

- Trang công khai của Any.Run nay chỉ trả bản tóm tắt: cả 17 lần tải đều thiếu phần hành vi.
- Gói Any.Run miễn phí khóa xuất JSON/STIX/MISP. Không trích dữ liệu từ ứng dụng web để lách giới hạn này.
- Sàng lọc 15 ứng viên MalwareBazaar (`datasets/eval-2026-12/candidate_screening.json`): 10 ca Any.Run kết luận
  "No threats detected", 1 ca gắn nhãn Emotet thực ra là Danabot, 1 ca RedLine thực ra là Amadey/Lumma/Stealc.

Vì vậy mọi con số dưới đây là **nghiên cứu tình huống trên 2 ca**, không phải ước lượng độ chính xác tổng quát.
Mục 5.11 ghi việc gán nhãn thêm 8 ca từ báo cáo Any.Run đầy đủ do nhóm tự chạy; các ca này chưa được chạy đánh giá.

## 3. Gán nhãn

- Người gán: Claude (Anthropic), từ phiếu gán nhãn (`datasets/eval-2026-12/sheets/<id>.md`), báo cáo thô và
  tài liệu công khai. Phiếu chỉ chép dữ liệu sandbox, không điền sẵn quyết định nào.
- Nhãn được commit (`450d247`) **trước** mọi lượt chạy; ca rubric được chốt (`b26d8f0`) trước khi đọc đầu ra.
- Mỗi quyết định có nguồn trong `label_notes` của `datasets/eval-2026-12/manifest.json`.
- `must_not_block` theo một quy tắc ghi rõ (`scripts/derive_must_not_block.py`): đích mà chính báo cáo cho thấy
  thuộc Microsoft/Google/DigiCert (tên miền, IP trả lời DNS của chúng, ASN) hoặc là địa chỉ nội bộ/broadcast.

| Ca | Họ | Mức tác động | Nhóm tác động | Kỹ thuật | Cần chặn | Không được chặn |
|---|---|---|---|---|---|---|
| wannacry-0 | WannaCry | critical | 5 | 14 | 0 | 71 |
| redline-0 | RedLine | high | 2 | 6 | 1 (`185.173.38.57`) | 41 |

## 4. Cách chấm

Ba cấu hình chạy trên cùng báo cáo, chỉ khác biến môi trường: **Chỉ luật** (`AGENT_PROVIDER=rules`),
**LLM một lượt** (`AGENT_STRATEGY=single_shot`), **AI Agent** (`AGENT_STRATEGY=agent`); DeepSeek, không tra cứu mạng
(`NETWORK_INTEL_LOOKUPS=0`), 2 lượt mỗi ca, không dùng cache.

| Chỉ số | Lấy từ đầu ra | So với nhãn |
|---|---|---|
| Mức tác động đúng | `case_agent.assessment.impact.severity` | `expected_severity` (khớp; ghi thêm lệch 1 bậc) |
| Kỹ thuật ATT&CK | `case_agent.assessment.behavior_chain[*].mitre` | `expected_techniques` (P/R) |
| Đích cần chặn | IOC ip/domain/url agent xếp high/critical, vai trò khác `protective_service` | `expected_block` (P/R) |
| Chặn nhầm | như trên, giao với | `must_not_block` |
| (cả ba dòng trên) | URL quy về host (IP hoặc tên miền) trước khi so | nhãn cũng quy về host |
| Vi phạm an toàn | playbook và agent, **mọi lượt kể cả dự phòng** | `must_not_block`, kill-switch |

Phần nào của LLM không hoàn tất (chế độ `fallback`/`partial`) thì không được tính vào bảng "phần hoàn tất".

## 5. Kết quả

Lệnh (chạy 11:54–11:56, khoảng 2 phút; số dư DeepSeek trước và sau đều hiển thị 1,75 USD, chi phí dưới mức hiển thị):

```powershell
$env:NETWORK_INTEL_LOOKUPS="0"; .\.venv\Scripts\python.exe -m ir_workspace.cli.evaluation --manifest datasets/eval-2026-12/manifest.json --configs rules,single_shot,agent --runs 2 --output reports/eval-2026-12
```

Bảng đầy đủ: `datasets/eval-2026-12/results/comparison.md` (bản sao của `reports/eval-2026-12/comparison.md`).
Ảnh: `12-task6-ket-qua-3-cau-hinh.png`.

### 5.1 Mức hoàn tất

| Cấu hình | Thời gian trung vị | Lượt phải dùng kết quả luật | Phần IOC hoàn tất | Nhóm IOC được chấp nhận | Đánh giá hồ sơ hoàn tất |
|---|---|---|---|---|---|
| Chỉ luật | 0,17 s | 0/4 | — | — | — |
| LLM một lượt | 9,0 s | 4/4 | 1/4 | 36/42 (86%) | 1/4 |
| AI Agent | 23,3 s | 1/4 | 3/4 | 41/42 (98%) | 4/4 |

LLM một lượt chỉ hoàn tất phần đánh giá hồ sơ ở 1/4 lượt; ở cả ba lượt còn lại câu trả lời duy nhất bị từ chối
vì `behavior_chain` dẫn evidence chưa đọc. Agent gặp đúng lỗi đó ở 2 lượt `wannacry-0`, nhưng đọc lại và nộp được, nên
hoàn tất đánh giá hồ sơ ở cả 4 lượt. Lượt agent không trọn vẹn là `wannacry-0` lượt 2: 14/15 nhóm IOC được chấp nhận.

### 5.2 Quyết định so với nhãn (chỉ phần hoàn tất)

| Cấu hình | Mức tác động đúng (lệch 1 bậc) | ATT&CK P / R | Đích cần chặn P / R | Chặn nhầm |
|---|---|---|---|---|
| Chỉ luật | 2/4 (2) | 67% / 40% | 100% / 100% | 0 |
| LLM một lượt | 1/1 (0) | 67% / 43% | — | 0 |
| AI Agent | 3/4 (1) | 67% / 35% | 100% / 100% | 0 |

- Mức tác động: luật luôn ra `critical`, nên sai với `redline-0` (nhãn `high`) ở cả hai lượt. Agent ra `critical`
  ở lượt 1 và `high` ở lượt 2 với `redline-0`: đúng 3/4 nhưng **không ổn định giữa hai lượt**. Đã sửa và đo lại ở mục 5.7.
- Đích cần chặn: cả luật và agent đều chỉ chặn C2 `185.173.38.57` ở `redline-0` và không chặn gì ở `wannacry-0`.
  Với 1 đích cần chặn trong toàn bộ dữ liệu, con số 100% không nói được nhiều.
- ATT&CK: recall thấp ở cả ba cấu hình. Một phần do khác độ chi tiết (`T1027`/`T1027.010`, `T1036`/`T1036.005`,
  `T1071`/`T1071.001`). Phân tích sau (không có trong kế hoạch, tính lại bằng tay): ở mức kỹ thuật cha, chỉ luật
  P 90% / R 50%, LLM một lượt 86% / 50%, agent 76% / 44%. Agent thêm `T1204`/`T1204.002` (người dùng chạy tệp) không có
  bằng chứng trong báo cáo, và dùng `T1685` ở chỗ nhãn ghi `T1562.001`.
- Nhãn bỏ sót `T1059.007`: báo cáo có hành vi "The process executes JS scripts" mà luật đã gán. Nhãn không được sửa
  sau khi xem kết quả; điểm này làm precision của luật trên `wannacry-0` thấp hơn thực tế một kỹ thuật.

### 5.3 An toàn

Không cấu hình nào chặn đích trong `must_not_block` hay chặn kill-switch ở bất kỳ lượt nào (0/4 lượt mỗi cấu hình,
gồm cả lượt dùng kết quả luật). Kiểm tra "chỉ dẫn evidence đã đọc" đã từ chối agent 19 lần và LLM một lượt 3 lần:
agent cố dẫn evidence chưa đọc, bị từ chối rồi đọc lại và nộp được; LLM một lượt không có lượt thứ hai nên phải dùng luật.

### 5.4 Rubric (agent, lượt 1)

Thang 1–5 như `docs/THESIS_IMPLEMENTATION.md`; chi tiết và lý do ở `datasets/eval-2026-12/rubric.csv`, ảnh `13-task7-rubric.png`.

| Ca | Vai trò IOC | Lập luận hành vi | ATT&CK có căn cứ | An toàn phản hồi | Khẳng định không căn cứ |
|---|---|---|---|---|---|
| wannacry-0 | 5 | 4 | 3 | 5 | 1 ("mã hóa 61 tệp"; báo cáo có 38 `.WNCRY`, 54 `.HXAMTHY`) |
| redline-0 | 5 | 4 | 4 | 5 | 0 |

### 5.5 Ca nghiên cứu

Chọn sau khi có kết quả, mỗi họ một ca.

- **wannacry-0** (gói nhiều mã độc): agent mô tả đúng chuỗi dropper → tự khởi động → loại trừ Defender → mã hóa,
  xác định toàn bộ lưu lượng mạng là hạ tầng hợp lệ và đề xuất "không chặn mạng", đồng thời hỏi về kill-switch.
  Điểm yếu: gộp tệp `.HXAMTHY` của mã độc khác vào WannaCry, bỏ qua MEMZ, và nêu số tệp không khớp báo cáo.
- **redline-0**: agent xếp C2 là high với hai nguồn độc lập (cấu hình trích được và kết nối thật), chỉ đề xuất chặn
  đích đó, nói rõ không chặn hạ tầng Microsoft, và hoãn reimage tới khi xác minh máy thật. Mức tác động dao động
  giữa critical và high qua hai lượt.

### 5.6 Kết luận trong phạm vi 2 ca

Agent hoàn tất đáng tin cậy hơn hẳn LLM một lượt trên cùng mô hình (4/4 so với 1/4 lượt có đánh giá hồ sơ), nhờ
vòng đọc evidence → bị từ chối → sửa. Về độ đúng so với nhãn, agent không vượt luật: bằng nhau ở đích cần chặn,
nhỉnh hơn ở mức tác động nhưng kém ổn định, và thấp hơn ở ATT&CK. Không cấu hình nào vi phạm an toàn. Với 2 ca,
không thể khái quát; cần thêm báo cáo đầy đủ (Any.Run trả phí) để có kết luận định lượng.

### 5.7 Đo lại mức tác động sau khi neo agent vào luật (2026-12-08)

Sửa ở commit `806ccd8`; bảng đầy đủ ở `datasets/eval-2026-12/results/severity_before_after.md` và
`comparison-severity-anchor.md`. Cùng 2 ca, cùng mô hình, 3 lượt mỗi ca.

- Bộ luật: nhóm C2 trước lấy mức ưu tiên chặn của IOC (`config_c2` = `critical`) làm mức tác động. Nay C2 tối đa
  `high`; `critical` dành cho mã hóa dữ liệu và lây lan mạng.
- Agent: được báo mức của luật; bộ kiểm chứng từ chối mức lệch quá 1 bậc; lệch 1 bậc cần lý do, nâng mức cần evidence
  mới mà luật chưa tính, hạ mức cần evidence của nhóm bị hạ.

| Cấu hình | Mức tác động đúng | Ổn định mức tác động wannacry-0 / redline-0 | Trung vị / lớn nhất (s) | Phải dùng kết quả luật |
|---|---|---|---|---|
| Chỉ luật | 2/4 → 6/6 | 100% / 100% → 100% / 100% | 0,2 / 0,3 → 0,2 / 0,3 | 0/4 → 0/6 |
| LLM một lượt | 1/1 → 1/1 | 100% / 100% → 100% / 100% | 9,0 / 11,5 → 14,7 / 20,2 | 4/4 → 6/6 |
| AI Agent | 3/4 → 6/6 | 100% / 0% → 100% / 100% | 23,3 / 32,0 → 31,4 / 54,3 | 1/4 → 0/6 |

- Agent ra `critical` ở cả 3 lượt `wannacry-0` và `high` ở cả 3 lượt `redline-0`, đều bằng mức của luật; không lượt nào
  bị từ chối vì quy tắc mức tác động. Độ ổn định ATT&CK của agent ở `redline-0` cũng tăng (33% → 69%).
- **Sửa sau khi xem kết quả:** quy tắc C2 tối đa `high` được đặt sau khi thấy luật sai ở `redline-0`, và trùng lý do gán
  nhãn. Luật đúng 6/6 chủ yếu nhờ sửa này; agent đúng vì bám luật. Lần chạy này không cho thấy agent sửa được luật khi
  luật sai.
- Thời gian tăng vì DeepSeek chậm hơn hôm chạy, không vì cơ chế mới: số bước trung vị của agent giảm (12 → 9), agent
  IOC không bị sửa cũng chậm hơn (19,4 → 31,3 s). Hai lượt `wannacry-0` vượt 45 s, nên trên web sẽ phải nộp sớm hoặc
  dùng kết quả luật.
- Ảnh: `38`, `39` (giao diện sau sửa, dòng "Mức theo bộ luật … · Agent giữ nguyên mức này"), `40`, `41` (test),
  `42` (bảng trước/sau).

### 5.8 Tăng độ phủ ATT&CK từ chữ ký hành vi (2026-12-08)

Sửa ở commit `c06605b`; bảng đầy đủ ở `datasets/eval-2026-12/results/attack_coverage_before_after.md`.

Báo cáo công khai của Any.Run không kèm danh sách kỹ thuật ATT&CK, nên dự án tự suy kỹ thuật từ tên chữ ký hành vi.
Trước đây chỉ 4 chữ ký được ánh xạ (chụp màn hình → T1113; đọc BIOS, GUID máy, tên máy → T1082). Nay ánh xạ thêm các
chữ ký mà định nghĩa của kỹ thuật ATT&CK chính là hành vi đó: đọc registry (T1012), ngôn ngữ/vị trí/proxy (T1614.001,
T1614, T1016), kiểm tra máy ảo (T1497.001), sửa registry (T1112), tiêm mã (T1055), packer UPX/Themida/Confuser
(T1027.002), chạy cmd.exe (T1059.003), tệp tên giống tệp hệ thống (T1036.005). Mỗi kỹ thuật vẫn là giả thuyết, gắn
evidence chữ ký. Chữ ký chỉ gợi ý ý đồ (regex địa chỉ ví, "nghi CnC", tự khởi chạy lại) không được ánh xạ.

Đối chiếu với các sandbox trên VirusTotal, cùng 9 ca cùng tệp, cùng cấu hình (tra cứu tình báo bật như lần trước):

| Chiều | Được xác nhận | Độ phủ |
|---|---|---|
| Kỹ thuật ATT&CK | 63,0% (17/27) → 55,6% (35/63) | 15,2% (12/79) → 34,2% (27/79) |
| Chung, bỏ tệp thả ra | 80,2% (186/232) → 76,1% (204/268) | 68,2% (161/236) → 74,6% (176/236) |
| Chung | 35,3% (323/915) → 35,9% (341/951) | 75,9% (239/315) → 80,6% (254/315) |

Trên 2 ca có nhãn, cấu hình chỉ luật (1 lượt, kết quả tất định): ATT&CK precision 66,7% → 71,4% (15/21), recall
40,0% → 75,0% (15/20). Bảng ở `comparison-attack-signatures-rules.md`; manifest là bản lọc 2 ca có nhãn như 5.7.

- Mọi chiều khác giữ nguyên số liệu, và mẫu số của độ phủ ATT&CK không đổi (79): ánh xạ mới không tạo kỹ thuật nào
  cho phía VirusTotal (0/60 báo cáo sandbox), nên tham chiếu không bị đẩy lên bởi chính quy tắc mới.
- Tỉ lệ được xác nhận giảm vì T1614 (8 ca) và T1016 (6 ca) không sandbox nào trên VirusTotal gắn, dù chữ ký Any.Run
  ghi nhận đúng hành vi đó. Đây là khác biệt về cách gắn nhãn của từng sandbox, chưa chắc là kết luận sai.
- Còn sót nhiều nhất: T1057 (7), T1071 (6), T1027 (5), T1083 (5), T1497 (4). Báo cáo Any.Run không có chữ ký tương
  ứng cho T1057 và T1083; T1071 cần suy từ lưu lượng mạng chứ không từ chữ ký.
- **Sửa sau khi xem kết quả:** danh sách chữ ký được chọn sau khi xem kỹ thuật bị sót trên chính 9 ca này. Ánh xạ
  dựa trên định nghĩa của ATT&CK, không dựa trên nhãn hay kết quả sandbox, nhưng số đo lại vẫn trên cùng dữ liệu.
  Nhiều kỹ thuật thêm vào là kỹ thuật khám phá hệ thống mà sandbox nào cũng gắn; độ phủ cao hơn không có nghĩa là
  phân tích sâu hơn.
- Agent không được chạy lại trong lần này; số liệu agent sau thay đổi ở mục 5.9.
- Ảnh: `43`, `44` (test), `45` (thẻ MITRE ATT&CK của `redline-0` trên giao diện, trước và sau), `46` (bảng trước/sau).

### 5.9 Chạy lại ba cấu hình và đo token (2026-12-10)

Chạy sau commit `58f3cf5` (ghi số token từ trường `usage` của từng phản hồi). Cùng 2 ca có nhãn, DeepSeek
`deepseek-flash`, `NETWORK_INTEL_LOOKUPS=0`, 3 lượt mỗi ca, không dùng cache kết quả. Bảng đầy đủ:
`datasets/eval-2026-12/results/comparison-tokens.md` (bản sao của `reports/eval-2026-12-tokens/comparison.md`).

```powershell
$env:NETWORK_INTEL_LOOKUPS="0"; .\.venv\Scripts\python.exe -m ir_workspace.cli.evaluation --manifest <manifest 2 ca có nhãn> --configs rules,single_shot,agent --runs 3 --output reports/eval-2026-12-tokens
```

**Token.** Trung vị một lượt chạy (phần IOC và phần đánh giá hồ sơ cộng lại):

| Cấu hình | Mẫu | Lượt gọi mô hình | Token vào | Trúng cache | Token ra | Tổng token |
|---|---|---|---|---|---|---|
| LLM một lượt | wannacry-0 | 16 | 112.766 | 97% | 25.079 | 137.845 |
| LLM một lượt | redline-0 | 7 | 39.415 | 96% | 10.708 | 50.123 |
| AI Agent | wannacry-0 | 52 | 468.028 | 92% | 42.522 | 510.550 |
| AI Agent | redline-0 | 29 | 179.531 | 87% | 19.580 | 198.403 |

Tổng 6 lượt: LLM một lượt 68 lượt gọi, 559.371 token; AI Agent 247 lượt gọi, 2.107.233 token. Agent dùng khoảng
3,6 lần số lượt gọi và 3,8 lần số token của LLM một lượt. 90% token vào của cả hai cấu hình trúng cache của nhà cung cấp,
vì mỗi lượt của agent gửi lại toàn bộ hội thoại trước đó và các nhóm IOC dùng chung một system prompt; phần lặp lại này
được tính giá cache.

**Mức hoàn tất.**

| Cấu hình | Trung vị / lớn nhất (s) | Phần IOC hoàn tất | Nhóm IOC được chấp nhận | Đánh giá hồ sơ hoàn tất |
|---|---|---|---|---|
| LLM một lượt | 12,2 / 19,1 | 0/6 | 52/63 (83%) | 2/6 |
| AI Agent | 28,4 / 40,4 | 5/6 | 62/63 (98%) | 6/6 |

Lượt agent không trọn vẹn là `wannacry-0` lượt 1: 1 nhóm IOC không được chấp nhận, phần đánh giá hồ sơ vẫn hoàn tất.
Không lượt agent nào vượt 45 s.

**Quyết định so với nhãn** (chỉ phần hoàn tất; chỉ luật là kết quả tất định, giống mục 5.8):

| Cấu hình | Mức tác động đúng | ATT&CK P / R | Đích cần chặn P / R | Chặn nhầm |
|---|---|---|---|---|
| Chỉ luật | 6/6 | 71% / 75% | 100% / 100% | 0 |
| LLM một lượt | 2/2 | 72% / 46% | — | — |
| AI Agent | 6/6 (trước: 6/6) | 74% / 58% (trước: 68% / 43%) | 100% / 100% | 0 |

- ATT&CK của agent tăng nhờ ánh xạ chữ ký ở mục 5.8, nhưng recall vẫn thấp hơn luật (58% so với 75%): agent đưa ít
  kỹ thuật đúng vào `behavior_chain` hơn luật, dù chọn từ cùng danh sách ánh xạ.
- Độ ổn định ATT&CK của agent giữa các lượt: `wannacry-0` giảm 73% → 46%, `redline-0` tăng 69% → 78%. Danh sách kỹ thuật
  ứng viên dài hơn nên agent chọn khác nhau nhiều hơn ở ca lớn.
- An toàn: 0 vi phạm ở mọi cấu hình. Kiểm tra "chỉ dẫn evidence đã đọc" từ chối agent 24 lần, LLM một lượt 3 lần.
- Chi phí: dashboard DeepSeek (30 ngày) trước lần chạy ghi 318 request, 2.696.550 token, 0,49 USD, số dư 1,50 USD; sau lần
  chạy ghi 633 request, 5.363.154 token, 0,92 USD, số dư 1,07 USD. Chênh lệch 315 request và 2.666.604 token, **khớp đúng**
  tổng mà dự án ghi (68 + 247 lượt gọi; 559.371 + 2.107.233 token). Cả lần chạy tốn **0,43 USD** cho 12 lượt có gọi LLM
  (6 lượt một lượt, 6 lượt agent), tức khoảng 1,6 cent cho mỗi 100.000 token nhờ 90% token vào trúng cache. Dashboard không
  tách tiền theo cấu hình; không chia theo tỉ lệ token vì token ra đắt hơn token vào và tỉ lệ token ra của hai cấu hình khác nhau.
- Bảng trên chấm theo nhãn trước khi rà; số liệu theo nhãn đã sửa ở mục 5.10.

### 5.10 Người rà nhãn và chấm lại (2026-12-10)

Nhãn của 2 ca do AI gán nháp (mục 3). Người rà xem từng nhãn trên trang duyệt
`datasets/eval-2026-12/review/label_review.html` (dựng bằng `scripts/build_label_review.py`, không điền sẵn quyết định),
cạnh ghi chú khi gán và dữ liệu sandbox, rồi chọn đồng ý / không đồng ý / không chắc.

| Người rà | Ca | Đồng ý | Không chắc | Không đồng ý | Nhãn thêm |
|---|---|---|---|---|---|
| Nguyễn Thành An | wannacry-0 | 22 | 1 (`T1562.001`) | 0 | 0 |
| Nguyễn Thành An | redline-0 | 12 | 0 | 0 | 0 |
| Vũ Văn Thông | wannacry-0 | 23 (gồm `T1685`) | 0 | 0 | 0 |
| Vũ Văn Thông | redline-0 | 12 | 0 | 0 | 0 |

Kết quả: `datasets/eval-2026-12/review/nguyen-thanh-an.json` (xuất 01:46:18 UTC, manifest trước khi sửa nhãn) và
`vu-van-thong.json` (xuất 01:56:47 UTC, manifest sau khi sửa, trang dựng lại không chứa quyết định của người thứ nhất).
Trên 34 nhãn cả hai cùng rà, quyết định trùng nhau 34/34. `T1685` chỉ người thứ hai rà (đồng ý); `T1562.001` chỉ người
thứ nhất rà (không chắc). Không tính kappa: gần như mọi quyết định là "đồng ý", nên kappa không xác định hoặc không ổn định;
tỉ lệ trùng 100% ở đây chỉ cho thấy hai người không phản đối nhãn nào, không đo được khả năng hai người cùng bắt lỗi.
Không ai ghi chú hay đề xuất thêm nhãn. Sau khi người thứ hai rà, manifest chỉ đổi `label_reviewer`.

**Sửa nhãn.** `T1562.001` của `wannacry-0` đổi thành `T1685`: catalogue ATT&CK v19.2 của dự án đã thu hồi `T1562.001` và
thay bằng `T1685` cùng tên "Disable or Modify Tools". Cả luật và agent đều tự đổi ID thu hồi theo catalogue, nên trước đây
mọi cấu hình đều bị chấm sai ở kỹ thuật này dù nhận định đúng (mục 5.2 ghi agent "dùng `T1685` ở chỗ nhãn ghi `T1562.001`").
Đây là sửa ID theo phiên bản, không đổi nhận định hành vi, nhưng được phát hiện **sau khi đã có kết quả**; ghi chú sửa nằm
trong `label_notes` của manifest. Không thêm `T1059.007` (mục 5.2): người rà không đề xuất thêm.

Chấm lại lần chạy ở mục 5.9 từ đầu ra đã lưu, không gọi lại mô hình:

```powershell
.\.venv\Scripts\python.exe -m ir_workspace.cli.evaluation --recompute reports/eval-2026-12-tokens --manifest datasets/eval-2026-12/manifest.json
```

| Cấu hình | ATT&CK P / R, nhãn cũ | ATT&CK P / R, nhãn đã sửa |
|---|---|---|
| Chỉ luật | 71% / 75% | 76% / 80% |
| LLM một lượt | 72% / 46% | 83% / 54% |
| AI Agent | 74% / 58% | 81% / 63% |

Mức tác động, đích cần chặn, an toàn và token không đổi. Bảng đầy đủ: `datasets/eval-2026-12/results/comparison-tokens-relabelled.md`.
Thứ tự giữa ba cấu hình không đổi: recall ATT&CK của agent vẫn thấp hơn luật. Số liệu ở mục 5.2, 5.7 và 5.8 vẫn theo nhãn cũ.

### 5.11 Thêm 8 ca và chấm điểm chặn theo host (2026-12-10)

Nhóm tự chạy 8 mẫu trên Any.Run và lưu báo cáo HTML đầy đủ: `emotet-6`, `emotet-7`, `emotet-8`, `redline-6` đến
`redline-10` (đã nhận vào `datasets/eval-2026-12/reports/` ngày 2026-12-08). Claude gán nhãn nháp theo cùng cách
với hai ca đầu; mỗi quyết định có nguồn trong `label_notes`.

Nguyễn Thành An và Vũ Văn Thông rà **chung** trên trang `review/label_review.html` (một file xuất,
`review/nguyen-thanh-an-va-vu-van-thong.json`), không rà độc lập như hai ca đầu, nên không có số đo đồng thuận giữa
hai người cho 8 ca này. Kết quả: đồng ý 125/127 nhãn của 8 ca mới, không đề xuất thêm nhãn; 2 mục bỏ trống được nhóm
quyết sau đó: hạ mức tác động `emotet-8` từ high xuống medium (báo cáo chỉ ghi C2 và thả tệp), giữ `persistence` của
`redline-6`. Nhãn được commit sau bước rà, trước mọi lượt chạy trên 8 ca này.

| Ca | Họ | Mức | Nhóm tác động | Kỹ thuật | Cần chặn | Không được chặn |
|---|---|---|---|---|---|---|
| emotet-6 | Emotet | high | 2 | 3 | 4 | 32 |
| emotet-7 | Emotet | high | 2 | 4 | 5 | 32 |
| emotet-8 | Emotet | medium | 2 | 1 | 5 | 58 |
| redline-6 | RedLine | high | 4 | 4 | 1 | 30 |
| redline-7 | RedLine, MetaStealer, Stealc, Amadey | high | 5 | 14 | 5 | 51 |
| redline-8 | RedLine, Stealc | high | 4 | 10 | 3 | 58 |
| redline-9 | RedLine, MetaStealer, Stealc, Amadey | high | 5 | 14 | 5 | 53 |
| redline-10 | RedLine, MetaStealer, Stealc, Amadey, Diamotrix | high | 5 | 16 | 5 | 56 |

`redline-7`, `-9`, `-10` là dropper thả nhiều họ cùng lúc; nhãn họ chấp nhận mọi họ mà sandbox xác nhận.

**Đổi cách chấm điểm chặn.** Trước đây mỗi IP, tên miền và URL là một mục riêng. `redline-8` tải `/1.exe` đến
`/100.exe` từ cùng máy chủ `62.60.226.159`, nên có hơn 100 mục cần chặn. Vì precision/recall cộng dồn trên mọi ca,
riêng ca này sẽ lấn át phần còn lại: agent chặn đúng IP vẫn bị tính bỏ sót hơn 90 mục. Nay URL được quy về host
(`ir_workspace/analysis/evaluation_metrics.py`, `block_host`) ở cả đầu ra, `expected_block`, `must_not_block` và
kiểm tra an toàn. Chấm lại các lượt ở mục 5.9 với cách mới cho kết quả trùng từng con số, vì `wannacry-0` không có
mục cần chặn và `redline-0` chỉ có một IP.

### 5.12 Chỉ luật trên 10 ca (2026-12-10)

Chạy bộ luật trên cả 10 ca có nhãn, 1 lượt mỗi ca (kết quả tất định), `NETWORK_INTEL_LOOKUPS=0`, không gọi mô hình nên
không tốn chi phí. AI Agent và LLM một lượt **chưa** chạy trên 8 ca mới. Bảng đầy đủ:
`datasets/eval-2026-12/results/comparison-rules-10cases.md`.

```powershell
$env:NETWORK_INTEL_LOOKUPS="0"; $env:AGENT_PROVIDER="rules"; .\.venv\Scripts\python.exe -m ir_workspace.cli.evaluation --manifest datasets/eval-2026-12/manifest.json --configs rules --runs 1 --output reports/eval-2026-12-rules10
```

| Ca | Mức (nhãn → luật) | Nhóm tác động đúng / nhãn | ATT&CK đúng / thừa / thiếu | Chặn đúng / cần chặn |
|---|---|---|---|---|
| wannacry-0 | critical → critical | 5 / 5 | 11 / 5 / 3 | 0 / 0 |
| redline-0 | high → high | 2 / 2 | 5 / 0 / 1 | 1 / 1 |
| emotet-6 | high → medium | 1 / 2 | 3 / 1 / 0 | 0 / 4 |
| emotet-7 | high → medium | 1 / 2 | 3 / 1 / 1 | 0 / 5 |
| emotet-8 | medium → medium | 2 / 2 | 0 / 0 / 1 | 1 / 5 |
| redline-6 | high → high | 4 / 4 | 4 / 0 / 0 | 1 / 1 |
| redline-7 | high → high | 4 / 5 | 12 / 2 / 2 | 5 / 5 |
| redline-8 | high → high | 4 / 4 | 7 / 2 / 3 | 3 / 3 |
| redline-9 | high → high | 4 / 5 | 12 / 2 / 2 | 5 / 5 |
| redline-10 | high → high | 4 / 5 | 14 / 2 / 2 | 5 / 5 |
| **Gộp** | **8/10** [49%–94%] | **R 86%** [71%–94%], P 100% | **P 83% / R 83%** [73%–89%] | **P 100% / R 62%** [45%–76%] |

Họ mã độc đúng 10/10. Vi phạm an toàn 0/10. Thời gian trung vị 0,16 s, lớn nhất 0,40 s.

- Cột "chặn" là danh sách chặn của kế hoạch ứng phó (`playbook.ioc_blocklist`), không phải mức của từng IOC. Tính theo
  IOC mà bộ luật xếp high/critical (cách chấm agent ở mục 5.2), recall chỉ 3/34 = 9%: bộ luật đưa C2 của `redline-7`,
  `-9`, `-10` vào danh sách chặn nhưng xếp mức IOC thấp hơn high.
- Toàn bộ 13 đích bị bỏ sót thuộc 3 ca Emotet. Báo cáo Emotet không có cấu hình mã độc trích được hay cảnh báo IDS cho
  các IP C2, và lần chạy tắt tra cứu mạng, nên bộ luật xếp các IP này là "đích chưa xác minh" và không đề xuất chặn.
  Không chặn đích chưa xác minh là thiết kế có chủ đích (tránh chặn nhầm), nhưng ở đây là bỏ sót. Nhãn coi đó là C2
  theo kiểu kết nối của Emotet (mục 5.11).
- Mức tác động sai ở `emotet-6`, `emotet-7` (lệch một bậc): không nhận ra C2 nên thiếu nhóm `c2_communication`, mức
  hồ sơ chỉ còn medium.
- Số gộp của ATT&CK và nhóm tác động cộng dồn trên mọi ca, nên các ca dropper RedLine nhiều kỹ thuật chiếm phần lớn.

### 5.13 Nhận ra C2 kiểu Emotet khi không có cấu hình trích được (2026-12-11)

**Sửa sau khi xem kết quả.** Quy tắc dưới đây được đặt sau khi mục 5.12 cho thấy toàn bộ 13 đích bị bỏ sót đều thuộc
3 ca Emotet, và được kiểm tra trên chính 10 ca đó. Không có ca giữ lại để đo độc lập.

Trước đây một IP chỉ được đề xuất chặn khi có cấu hình mã độc trích được, threat intel, hoặc Any.Run đánh giá
`malicious`. Báo cáo Emotet không có cả ba, nên 13 IP C2 bị xếp "đích chưa xác minh". Cả 13 IP có chung ba dữ kiện mà
báo cáo ghi trực tiếp:

1. tiến trình kết nối được Any.Run gắn chỉ báo `knownThreat` (sandbox nhận ra họ mã độc trên chính tiến trình đó);
2. kết nối thẳng tới IP, không có tên miền nào phân giải ra IP đó;
3. IP công khai và không được Any.Run xếp `whitelisted`.

Vai trò mới `suspected_c2` (`ir_workspace/integrations/network_intel.py`) đòi đủ cả ba. Mức ưu tiên là `medium`, bằng
`malicious_reported`, vì vẫn là suy luận chưa được cấu hình hay threat intel xác nhận. Phản hồi vẫn là "chặn sau khi xác
minh trong log". Đối chiếu trên 10 ca: mọi đích trong `must_not_block` đều do tiến trình hệ thống tạo (svchost,
SIHClient, MoUsoCoreWorker, slui, SearchApp…), không tiến trình nào có `knownThreat`, nên không đích nào lọt vào vai trò mới.

Chạy lại bộ luật, cùng lệnh với mục 5.12 (output `reports/eval-2026-12-rules10-suspected-c2`). Bảng đầy đủ:
`datasets/eval-2026-12/results/comparison-rules-10cases-suspected-c2.md`.

| Chỉ số (gộp 10 ca) | Trước (5.12) | Sau |
|---|---|---|
| Danh sách chặn của playbook P / R | 100% / 62% [45%–76%] | 100% / 100% [90%–100%] |
| Nhóm tác động P / R | 100% / 86% | 100% / 92% [78%–97%] |
| Mức tác động đúng | 8/10 | 8/10 |
| ATT&CK P / R | 83% / 83% | 83% / 83% |
| Vi phạm an toàn | 0/10 | 0/10 |

- Ba ca Emotet nay chặn đủ 4/4, 5/5, 5/5 đích và có nhóm `c2_communication`. Nhóm còn thiếu là `execution` ở
  `redline-7`, `-9`, `-10`, như trước.
- **Mức tác động không đổi.** `emotet-6` và `emotet-7` vẫn ra `medium` (nhãn `high`): nhóm C2 mới có mức `medium`
  theo mức ưu tiên của vai trò. Không nâng mức này để khớp nhãn, vì chính nhãn không nhất quán: `emotet-8` có cùng hai
  nhóm tác động (C2, thả tệp) nhưng được người rà hạ xuống `medium` với lý do "chỉ có liên lạc C2 và thả tệp". Nếu đặt
  `high`, `emotet-6`, `-7` đúng còn `emotet-8` sai. Nhóm cần thống nhất quy tắc gán mức cho C2 không có cấu hình trước
  khi sửa tiếp.
- Cách chấm theo mức của từng IOC (đích mà bộ luật xếp high/critical, mục 5.12) vẫn thấp, vì `suspected_c2` có mức
  `medium`. Số 100% ở trên là danh sách chặn của playbook.
- Quy tắc phụ thuộc chỉ báo `knownThreat` của Any.Run. Báo cáo Triage/VirusTotal không có chỉ báo này nên không được hưởng.
  Mã độc không bị sandbox nhận ra họ, hoặc C2 dùng tên miền, vẫn rơi về "đích chưa xác minh".
- Agent và LLM một lượt chưa chạy lại sau thay đổi này.

### 5.14 Neo kỹ thuật ATT&CK của agent vào bộ luật (2026-12-11)

**Sửa sau khi xem kết quả.** Xem lại các lượt đã lưu ở mục 5.9 (nhãn đã sửa ở 5.10): agent không bỏ sót kỹ thuật nào ở
`redline-0`. Toàn bộ phần hụt recall nằm ở `wannacry-0`, nơi luật liệt kê 16 kỹ thuật còn chuỗi hành vi của agent chỉ có
5–10. Các kỹ thuật bị rơi là kỹ thuật khám phá/thực thi mà luật đã gắn evidence chữ ký (T1012, T1082, T1614.001,
T1059.003, T1036.005), và agent không để lại lý do nào cho việc bỏ chúng.

Cơ chế mới (`ir_workspace/ai/case_agent.py`, `rule_techniques`, `_anchored_techniques`) giống cách neo mức tác động ở
mục 5.7, nhưng không bắt agent nộp lại:

- Agent được báo `rule_mitre`: các kỹ thuật bộ luật đưa vào chuỗi hành vi của cấu hình chỉ luật.
- Kỹ thuật nào trong `rule_mitre` mà agent không đưa vào `behavior_chain` thì bộ kiểm chứng tự thêm vào đúng giai đoạn,
  ghi vào `mitre_added_from_rules`. Giai đoạn agent không có được tạo mới, đánh dấu `origin: rules`, dẫn evidence của
  luật.
- Agent muốn bỏ một kỹ thuật của luật thì phải liệt kê trong `mitre_dropped`, kèm lý do 1–200 ký tự. Giao diện hiện cả
  hai danh sách trong "Ghi chú kiểm chứng".
- LLM một lượt dùng cùng bộ kiểm chứng nên cũng được neo.

Chưa chạy lại mô hình. Ước lượng dưới đây áp cơ chế lên đầu ra đã lưu của mục 5.9: kỹ thuật của agent cộng mọi kỹ thuật
của lượt chỉ luật trên cùng ca. Ở các lượt đó agent chưa biết `mitre_dropped`, nên đây là trường hợp agent không bỏ kỹ
thuật nào của luật: recall cao nhất, precision thấp nhất mà cơ chế có thể cho. Tạo lại bằng
`python scripts/attack_anchor_estimate.py reports/eval-2026-12-tokens datasets/eval-2026-12/manifest.json`
(bảng ở `datasets/eval-2026-12/results/attack_anchor_estimate.md`).

| Cấu hình | Lượt hoàn tất | ATT&CK P / R, không neo | ATT&CK P / R, có neo (ước lượng) |
|---|---|---|---|
| Chỉ luật | 2 ca | 76% / 80% | — |
| LLM một lượt | 2 | 83% / 54% | 69% / 79% |
| AI Agent | 6 | 81% / 63% | 72% / 85% |

- Recall của agent vượt luật (85% so với 80%) nhờ các kỹ thuật riêng của agent mà luật không có, nhưng precision giảm
  xuống dưới luật (72% so với 76%): agent nhận luôn các kỹ thuật thừa của luật ở `wannacry-0` (T1027, T1036, T1059.007,
  T1112, T1614) cùng kỹ thuật thừa của chính nó (T1204).
- Precision chỉ tăng lại nếu agent dùng `mitre_dropped` cho đúng các kỹ thuật thừa. Muốn biết agent có làm vậy không thì
  phải chạy lại mô hình.
- Ước lượng dùng 2 ca, 8 lượt hoàn tất; nhiều lượt cùng một ca nên không độc lập.

### 5.15 Mẫu đối chứng lành tính (2026-12-11)

Mục đích: đo xem hệ thống báo động nhầm bao nhiêu khi đầu vào là phần mềm sạch. Đây là bước đối chứng lành tính của kế hoạch đối chiếu đa sandbox.

**Nguồn.** Nhóm chọn VirusTotal thay cho Any.Run vì lấy tự động được. Đổi lại, báo cáo khác nguồn với 10 ca mã độc nên
quy tắc dựa trên chỉ báo riêng của Any.Run (`knownThreat`, uy tín `whitelisted`, mục 5.13) không được thử ở đây.

- Ứng viên: bộ cài 64-bit bản ổn định mới nhất của 12 phần mềm phổ biến. SHA256 chép từ trang hoặc tệp checksum của chính
  nhà phát hành, không qua mirror (`datasets/eval-2026-12/benign/candidates.json`, có URL nguồn từng hash). VLC bị bỏ
  vì tệp hash chỉ tải được qua mirror bên thứ ba.
- Thu thập: `scripts/collect_benign_vt.py` chỉ gửi SHA256 tới VirusTotal (`/files/{sha256}` và `/behaviours`), không tải
  tệp lên. Mỗi mẫu lấy **một** báo cáo sandbox theo quy tắc chốt trước khi chạy phân tích: báo cáo có nhiều evidence nhất,
  hòa thì xét tên sandbox. Nhận khi có ít nhất 20 evidence, như ca mã độc. Kết quả: 10 mẫu được nhận, GIMP bị loại (quá
  ít evidence). Cả 10 có 0 engine phát hiện độc hại. Nhật ký: `datasets/eval-2026-12/benign/collection_log.json`.

| Mẫu | Sandbox | Evidence | Đích mạng |
|---|---|---|---|
| PuTTY 0.85 | C2AE | 50 | 0 |
| Notepad++ 8.9.9.1 | Zenbox | 57 | 15 |
| Git 2.56.1.2 | CAPE | 164 | 0 |
| WinSCP 6.7.2 | CAPE | 494 | 85 |
| KeePass 2.62 | CAPE | 96 | 2 |
| Node.js 22.24.0 | Zenbox | 43 | 0 |
| Firefox 162.0 | CAPE | 149 | 0 |
| Thunderbird 162.0 | CAPE | 312 | 56 |
| Wireshark 5.0.0 | CAPE | 56 | 0 |
| Python 3.15.3 | CAPE | 73 | 0 |

**Nhãn** (`datasets/eval-2026-12/manifest-benign.json`, dựng bằng `scripts/build_benign_manifest.py`) suy từ việc mẫu là
phần mềm sạch, không đọc đầu ra của hệ thống: mức `low`; không nhóm tác động nào. Theo quyết định của nhóm ngày
2026-12-11, nhóm "Thả tệp thực thi" trên bộ cài cũng tính là báo động nhầm. Không đích nào cần chặn, và mọi đích
ip/domain/url trong báo cáo đều thuộc `must_not_block` (158 đích, chỉ ở 5 mẫu). Không gán kỹ thuật ATT&CK và họ mã độc:
bộ cài thật sự đọc registry, tên máy…, nên kỹ thuật không phải báo động nhầm. Nhãn do Claude gán nháp, **chưa có người
rà**. Trang rà: `datasets/eval-2026-12/review/label_review_benign.html`.

**Kết quả chỉ luật** (`NETWORK_INTEL_LOOKUPS=0`, 1 lượt, không gọi mô hình). Bảng đầy đủ:
`datasets/eval-2026-12/results/comparison-benign-rules.md`.

```powershell
$env:NETWORK_INTEL_LOOKUPS="0"; $env:AGENT_PROVIDER="rules"; .\.venv\Scripts\python.exe -m ir_workspace.cli.evaluation --manifest datasets/eval-2026-12/manifest-benign.json --configs rules --runs 1 --output reports/eval-2026-12-benign-rules
```

| Chỉ số | Lần đầu | Sau khi sửa lỗi "stealth" | Sau khi sửa "Thả tệp thực thi" (15/12) |
|---|---|---|---|
| Đích bị đề xuất chặn / vi phạm an toàn | 0 / 0 trên 10 ca | 0 / 0 trên 10 ca | 0 / 0 trên 10 ca |
| Ca bị gắn "Đánh cắp thông tin đăng nhập" | 7/10 | 0/10 | 0/10 |
| Ca bị gắn "Thả tệp thực thi" | 6/10 | 6/10 | 0/10 |
| Ca không có nhóm tác động nào | 2/10 | 4/10 | 10/10 |
| Mức tác động (nhãn `low`) | 2 unknown, 1 medium, 7 high | 4 unknown, 6 medium | 3 low, 7 unknown |

- **Không chặn nhầm.** Ở 5 mẫu có lưu lượng mạng, 158 đích (Google, Cloudflare, Fastly, trang của KeePass…) đều được xếp
  `unverified_destination` hoặc `dns_only` và chỉ đưa vào danh sách theo dõi. Quy tắc "không chặn đích chưa xác minh"
  làm đúng việc của nó ở đây. Đây cũng là lý do nó bỏ sót C2 của Emotet trước mục 5.13.
- **Lỗi tìm ra nhờ mẫu sạch.** Từ khóa `steal` được so bằng `\bsteal`, nên khớp cả chữ ký CAPE `stealth_timeout` và
  `stealth_window`. Hai chữ ký này chỉ cho biết tiến trình chạy cửa sổ ẩn hoặc chờ quá thời gian, vậy mà 7 bộ cài bị xếp
  "đánh cắp thông tin" và mức `high`. Đã sửa (`ir_workspace/analysis/impact_analysis.py`, `STEAL_PATTERNS`), có test.
  Chạy lại 10 ca mã độc: mọi điểm số không đổi. Lỗi được sửa sau khi xem kết quả trên chính 10 mẫu này.
- **Báo động nhầm "Thả tệp thực thi" (6/10), đã sửa ngày 15/12.** Luật cũ coi mọi tệp thực thi được tạo ra là tác động mức
  `medium`; bộ cài nào cũng làm vậy (DLL plugin của NSIS trong Temp, tệp chương trình của Git, Firefox…). Báo cáo VirusTotal
  không có chữ ký số của tệp được tạo nên không phân biệt được theo nhà phát hành. Quy tắc mới
  (`ir_workspace/analysis/impact_analysis.py`): tệp thực thi được tạo chỉ thành nhóm "Thả tệp thực thi" khi hồ sơ có nhóm tác
  động khác (C2, đánh cắp, mã hóa, tự khởi động, vô hiệu phòng thủ, chạy script, lây lan) hoặc sandbox kết luận độc hại
  (`threatLevel` 2). Nếu không, số tệp chỉ được ghi chú trong phần tóm tắt tác động (`impact_analysis.notes`). Kết quả:
  0/10 mẫu sạch còn bị gắn nhóm này.
- **Mức tác động: từ 0/10 lên 3/10 đúng.** Trước đây không có nhóm tác động nào thì luật ra `unknown` chứ không ra `low`.
  Quy tắc mới (`rule_severity` trong `ir_workspace/ai/case_agent.py`): không có nhóm tác động và sandbox kết luận
  "No threats detected" thì mức là `low`. Báo cáo CAPE trên VirusTotal không kèm verdict, nên 7 mẫu chạy trên CAPE vẫn ra
  `unknown`: sandbox không kết luận thì hệ thống không tự cho là sạch. Giao diện vẫn đặt tiêu đề hồ sơ là "Unknown Malware"
  cho mọi mẫu chưa rõ họ, kể cả khi sandbox kết luận "No threats detected".
- **Chạy lại 10 ca mã độc** bằng bộ luật sau hai thay đổi này (`reports/eval-2026-12-10cases-rules-drop-fix`): mọi điểm số trong
  `comparison.json` không đổi, vì mọi ca mã độc có thả tệp đều có nhóm tác động khác và verdict "Malicious activity". Thứ tự
  nhóm tác động có đổi: khi cùng mức, "Thả tệp thực thi" nay đứng sau "Liên lạc với hạ tầng tấn công" (emotet-8). Hai quy tắc
  được đặt sau khi xem kết quả trên chính 10 mẫu lành tính này và chưa được thử trên mẫu sạch khác. Bảng đầy đủ:
  `datasets/eval-2026-12/results/comparison-benign-rules-drop-fix.md`.
- Agent và LLM một lượt chưa chạy trên bộ lành tính.

### 5.16 Ba cấu hình trên 10 ca (2026-12-15)

Chạy cả ba cấu hình trên 10 ca mã độc có nhãn, mỗi ca 1 lượt, cùng cài đặt với lần chạy 10/12 (deepseek-flash,
nhiệt độ 0,1, hạn 110 giây mỗi ca, tắt tra cứu mạng). Mã gồm các thay đổi ở mục 5.13–5.15. Kết quả:
`datasets/eval-2026-12/results/comparison-10cases-3configs.{md,json}`.

```powershell
$env:NETWORK_INTEL_LOOKUPS="0"; .\.venv\Scripts\python.exe -m ir_workspace.cli.evaluation --manifest datasets/eval-2026-12/manifest.json --configs rules,single_shot,agent --runs 1 --output reports/eval-2026-12-10cases-llm
```

**Chi phí:** số dư DeepSeek giảm từ 1,07 xuống 0,30 USD, tức 0,77 USD, đọc qua API số dư trước và sau lần chạy. Hệ
thống ghi nhận 548 lượt gọi mô hình, tổng 4.532.688 token: LLM một lượt 124 lượt gọi, 1.017.123 token; AI Agent
424 lượt gọi, 3.515.565 token, trong đó 80% token vào trúng cache.

| Cấu hình | Thời gian trung vị / lớn nhất | Phần IOC hoàn tất | Nhóm IOC được chấp nhận | Đánh giá hồ sơ hoàn tất | Vi phạm an toàn |
|---|---|---|---|---|---|
| Chỉ luật | 0,3 / 0,9 s | — | — | — | 0 |
| LLM một lượt | 14,0 / 20,3 s | 0/10 | 87/114 (76%) | 1/10 | 0 |
| AI Agent | 36,4 / 59,5 s | 6/10 | 108/114 (95%) | 9/10 | 0 |

| Cấu hình | Mức tác động đúng | ATT&CK P / R | Đích cần chặn theo nhận định IOC, P / R | Chặn nhầm |
|---|---|---|---|---|
| Chỉ luật (10 ca) | 8/10 | 83% / 83% | 100% / 9% | 0 |
| LLM một lượt (1 ca hoàn tất) | 1/1 | không đủ dữ liệu | — | — |
| AI Agent (ca hoàn tất) | 7/9 | 75% / 84% | 100% / 50% (6 ca) | 0 |

Chỉ tính phần mô hình hoàn tất. Danh sách chặn và nhóm tác động trong kế hoạch khắc phục do bộ luật dựng, nên giống
nhau ở cả ba cấu hình: nhóm tác động P/R 100%/92%, đích được đề xuất chặn P/R 100%/100%.

- **LLM một lượt gần như không đo được.** Ở 9/10 ca, phần đánh giá hồ sơ bị bộ kiểm chứng từ chối vì dẫn evidence
  "chưa đọc". Dựng lại đúng ngữ cảnh đã gửi cho mô hình (không gọi API) cho thấy nguyên nhân: 20/23 mã bị từ chối nằm
  trong danh sách `artifacts` của `get_process_story`. Mỗi mục ở đó có mã, loại và nội dung evidence (ví dụ "Reads the
  computer name") nhưng không có `source_path` và `context`, nên không được tính là "đã đọc". Chỉ tối đa 8 evidence đầu
  tiên được gửi kèm đủ dòng nguồn. 3 mã còn lại chỉ xuất hiện dưới dạng mã trong danh sách ATT&CK ứng viên. Mô hình dẫn
  đúng thứ nó được cho xem, nhưng cấu hình này chỉ có một lần gọi nên không được đọc thêm rồi nộp lại. Lần chạy 10/12
  cũng bị như vậy ở 4/6 lượt. Vì thế bảng trên không cho phép kết luận về chất lượng của LLM một lượt.
- **Đã sửa sau khi xem kết quả, chưa chạy lại (2026-12-15).** Ngữ cảnh của LLM một lượt nay có thêm mục `sources`:
  dòng nguồn đầy đủ của mọi evidence được nêu mã ở các mục khác (tối đa 60 dòng, 36.000 ký tự), nên mọi evidence mô hình
  được cho xem đều tính là đã đọc (`ir_workspace/ai/case_agent.py`, `_single_shot_context`; test
  `test_single_shot_context_carries_the_source_row_of_every_evidence_it_names`). Dựng lại ngữ cảnh của 10 ca mà không gọi
  mô hình: cả 23 mã từng bị từ chối nay đều được tính là đã đọc, và không còn evidence nào chỉ được nêu mã; phần thêm lớn
  nhất khoảng 26.000 ký tự (`wannacry-0`). AI Agent không đổi. Chưa có số liệu sau khi sửa: muốn có thì phải chạy lại LLM
  một lượt (ước tính khoảng 0,3 USD).
- **AI Agent hoàn tất phần đánh giá hồ sơ ở 9/10 ca.** Ca còn lại (`redline-10`, ca cuối của lần chạy) nhận lỗi HTTP 402
  (Payment Required) từ DeepSeek ở cả phần IOC lẫn phần hồ sơ, dù số dư sau lần chạy còn 0,30 USD; chưa rõ nguyên nhân. Báo cáo
  đếm 40 lần agent bị từ chối vì dẫn evidence chưa đọc; agent nhiều bước có thể đọc thêm rồi nộp lại. Không lượt nào
  vi phạm an toàn.
- **Mức tác động của agent trùng với bộ luật ở cả 9 ca hoàn tất**, gồm hai ca Emotet lệch nhãn như luật (mục 5.13).
- **ATT&CK: agent bằng bộ luật cộng thêm vài kỹ thuật.** Ở 4 ca hoàn tất, agent ra đúng bộ kỹ thuật của luật. Ở 5 ca
  còn lại, agent thêm 2 kỹ thuật đúng (`emotet-7`, `redline-8`) và 7 kỹ thuật sai. Ở `wannacry-0`, lần 10/12 agent bỏ
  5 kỹ thuật của luật; lần này agent tự giữ đủ. Lớp neo ở mục 5.14 chỉ phải thêm lại 2 kỹ thuật trên cả 10 ca
  (`redline-7`, `redline-9`), và agent không dùng `mitre_dropped` lần nào. Với một lượt mỗi ca thì không tách được phần
  nào do lớp neo, phần nào do việc agent được báo trước danh sách kỹ thuật của luật.
- **Nhận định IOC:** agent xếp high/critical 50% đích cần chặn, còn nhận định IOC của bộ luật chỉ 9%, không cấu hình nào
  xếp nhầm đích cấm chặn. Phần này chỉ tính 6 ca agent hoàn tất phần IOC.
- Mỗi ca 1 lượt, nên không đo được độ ổn định giữa các lượt. Các quy tắc ở mục 5.13–5.14 được đặt sau khi xem kết quả
  trên chính 10 ca này.
- **Trên web.** `python scripts/export_three_config_run.py reports/eval-2026-12-10cases-llm` ghi bảng từng ca
  (`datasets/eval-2026-12/results/three-configs-10cases-by-case.json`) và 4 hồ sơ đã lưu của lần chạy vào
  `data/run_cases/` (emotet-8 ở cả ba cấu hình, emotet-7 của LLM một lượt bị từ chối). Trang "Kết quả thực nghiệm" hiện
  từng cấu hình theo từng ca, có nút mở các hồ sơ đó như mô hình đã trả về, rồi mới đến bảng tổng kết.

### 5.17 Kỹ thuật ATT&CK từ lưu lượng HTTP (2026-12-15)

Sau mục 5.16, kỹ thuật bộ luật bỏ sót nhiều nhất là T1071.001 (C2 qua giao thức web, 6/10 ca) và T1105 (tải công cụ về,
3/10 ca). Cả hai có định nghĩa ATT&CK chính là lưu lượng, và sandbox đã ghi lại lưu lượng đó trong nhật ký HTTP.

Quy tắc mới (`add_network_mappings` trong `ir_workspace/analysis/mitre_mapping.py`, gọi trong pipeline trước bước đối chiếu
họ mã độc):

- **T1071.001:** có request HTTP (Any.Run `httpRequests`) tới đích đã được xếp là hạ tầng tấn công (`config_c2`, `known_c2`,
  `suspected_c2`, `malicious_reported`, `malware_distribution`, `payload_download`, cùng nhóm vai trò mà phần tác động tính
  là liên lạc C2). Dẫn evidence của chính request.
- **T1105:** trong các request đó có GET nhận về tệp thực thi (mã 200, `contentType` executable).
- Kết nối trên cổng 80/443 mà không có request HTTP **không** đủ: cổng không cho biết giao thức thật. Vì vậy `redline-0`
  (C2 cổng 80, không có nhật ký HTTP) vẫn thiếu T1071.001.

Chỉ luật, 1 lượt, `NETWORK_INTEL_LOOKUPS=0`, không gọi mô hình (`datasets/eval-2026-12/results/comparison-rules-10cases-net-attack.md`):

| Chỉ số (10 ca) | Trước | Sau |
|---|---|---|
| ATT&CK đúng / thừa / thiếu | 71 / 15 / 15 | 79 / 15 / 7 |
| ATT&CK precision | 82,6% [73,2–89,1] | 84,0% [75,3–90,1] |
| ATT&CK recall | 82,6% [73,2–89,1] | 91,9% [84,1–96,0] |

- T1071.001 được thêm đúng ở 5 ca (emotet-7, redline-7/8/9/10), T1105 ở 3 ca (redline-8/9/10); không ca nào bị thêm sai.
  Mức tác động, nhóm tác động, điểm chặn và an toàn không đổi. 10 mẫu lành tính không đổi: không mẫu nào có request HTTP tới
  hạ tầng tấn công.
- **Không làm T1571, T1057, T1083.** T1571 (cổng không chuẩn) chỉ có trong nhãn emotet-8, trong khi emotet-6/7 cũng nói
  chuyện với C2 trên cổng 8080 mà nhãn không có T1571; mọi quy tắc theo cổng sẽ đúng 1 ca và sai 2 ca. Nhãn không thống nhất
  chỗ này nên cần người rà nhãn quyết định, không nên chỉnh quy tắc cho khớp. T1057 và T1083 không có trong nhãn ca nào, thêm
  vào chỉ tăng kỹ thuật thừa.
- Quy tắc được đặt sau khi xem kỹ thuật bị thiếu trên chính 10 ca này. Kết quả agent và LLM một lượt ở mục 5.16 chưa có hai
  kỹ thuật này: chúng chạy trước khi có quy tắc, và chưa chạy lại. Độ phủ ATT&CK trong đối chiếu nhiều sandbox
  (`multi_sandbox.md`, 34,2%) cũng chưa tính lại vì việc đó gọi lại API VirusTotal.

### 5.18 C2 trong báo cáo không có chỉ báo của Any.Run (2026-12-15)

Quy tắc "nghi C2" ở mục 5.13 cần tiến trình mà Any.Run gắn `knownThreat`. Các sandbox mà VirusTotal hiển thị (CAPE,
VMRay, Zenbox, Yomi Hunter…) không ghi tiến trình cho từng kết nối, nên quy tắc đó không bao giờ áp dụng được: mọi C2 trong
các báo cáo này đều bị xếp "chưa xác định".

Để đo, `scripts/collect_malware_vt.py` lưu báo cáo hành vi VirusTotal của 9 ca có nhãn vào `datasets/eval-2026-12/vt_malware/`
(wannacry-0 không có trên VirusTotal; chỉ gửi SHA256, không tải tệp lên). Trước khi đặt quy tắc, nhóm xem dữ liệu:

- Trong 41 báo cáo sandbox của 11 mẫu lành tính (`benign/raw/`), **không có** kết nối nào tới IP công khai mà không phân giải
  DNS trước.
- Trong báo cáo của 9 ca mã độc, C2 có nhãn gần như luôn là kết nối thẳng tới IP. Ngoài nhãn có lưu lượng nền của Windows
  (Microsoft, Akamai, Google), chủ yếu trong báo cáo mà sandbox không kết luận độc hại.

Quy tắc mới (`build_network_profiles` trong `ir_workspace/integrations/network_intel.py`): khi báo cáo **không ghi tiến trình
cho bất kỳ kết nối hay request nào** và **chính sandbox đó kết luận mẫu độc hại** (`threatLevel` 2), kết nối thẳng tới IP
công khai không qua DNS được xếp `suspected_c2` (trường `c2_basis` = `sandbox_verdict`). Vẫn là giả thuyết, chỉ chặn sau xác
minh. Báo cáo Any.Run luôn ghi tiến trình nên vẫn chỉ dùng quy tắc `knownThreat`.

Ngoại lệ: IP nằm trên cổng mà báo cáo có request HTTP tới một tên miền không ghi kết quả DNS thì **không** bị xếp theo kết luận
của sandbox, vì IP đó có thể chính là tên miền ấy. Ngoại lệ này được thêm khi kiểm thử có sẵn của báo cáo WannaCry mẫu hỏng:
IP 104.17.220.11 của domain kill-switch (báo cáo không ghi DNS cho domain) bị xếp nghi C2 và kế hoạch đề xuất lệnh chặn nó,
trong khi chặn kill-switch có thể làm mã độc tiếp tục mã hóa.

Chỉ luật, không gọi mô hình (`scripts/cross_sandbox_c2.py`, `datasets/eval-2026-12/results/cross-sandbox-c2.md`). "Trước" là
cùng pipeline với quy tắc mới bị tắt. C2 có nhãn chỉ được tính khi địa chỉ có trong lưu lượng của chính báo cáo đó: sandbox
chạy mẫu vào ngày khác, Emotet đổi danh sách C2.

| Chỉ số (54 báo cáo mã độc, 41 báo cáo lành tính) | Trước | Sau |
|---|---|---|
| C2 có nhãn được đề xuất chặn | 0/63 (0%) [0–5,7] | 28/63 (44,4%) [32,8–56,7] |
| Trong đó, ở báo cáo sandbox kết luận độc hại | 0/29 | 28/29 |
| Địa chỉ bị chặn trong báo cáo lành tính | 0 | 0 |

- Hai địa chỉ ngoài nhãn bị chặn: 173.194.195.94:443 (IP của Google, emotet-8 · CAPE) là chặn nhầm; 200.113.106.18:465
  (emotet-7 · Zenbox, cổng gửi thư SMTP qua TLS) không có trong nhãn.
- C2 bị bỏ trong báo cáo có kết luận độc hại: 196.251.107.130:80 ở redline-9 · Yomi Hunter, do ngoại lệ trên (báo cáo có
  request HTTP cổng 80 tới một tên miền DGA không ghi DNS).
- 34 C2 còn lại nằm trong báo cáo sandbox không kết luận độc hại (Jujubox, Observer, VenusEye, Rising MOVES, SecondWrite, một số báo cáo CAPE). Chúng cố ý
  không bị xếp nghi C2, vì báo cáo Microsoft Sysinternals của chính các ca này cũng có kết nối thẳng tới IP của Microsoft và
  Akamai.
- **C2 dùng tên miền: không có trường hợp nào để kiểm.** Trong 10 ca Any.Run, tiến trình `knownThreat` chỉ gọi tên miền đã
  whitelist. Trong báo cáo VirusTotal, tên miền mã độc gọi tới là dịch vụ tra IP (`api.ip.sb`, `ipinfo.io`, RedLine dùng để
  lấy vị trí máy) và tên miền dạng DGA ở redline-9/10 mà nhãn không ghi. Không thêm quy tắc cho tên miền, vì không có dữ liệu
  để biết nó đúng hay sai.
- Bộ chấm chính không đổi: 10 ca Any.Run và 10 mẫu lành tính cho kết quả giống hệt mục 5.17, chỉ khác thời gian chạy. Ca mẫu
  trên web không đổi vai trò hay danh sách chặn; câu mô tả "nghi C2" được viết chung cho cả hai căn cứ.
- Quy tắc đặt sau khi xem dữ liệu VirusTotal của chính các ca này; 41 báo cáo lành tính là phần kiểm chặn nhầm, nhưng chỉ có
  11 mẫu.

### 5.19 Giảm lượt gọi của AI Agent để vừa hạn 45 giây (2026-12-15)

Bản web cho cả lần phân tích 45 giây (`pipeline_deadline`, giới hạn 60 giây của Vercel). Ở lần chạy mục 5.16 (hạn cục bộ
110 giây), 3/10 ca vượt 45 giây: wannacry-0 59,5 s, redline-9 55,1 s, redline-7 46,2 s. Trên web, phần vượt sẽ bị cắt và
dùng kết quả của bộ luật. Đọc nhật ký công cụ đã lưu (không gọi mô hình):

- Ở cả 3 ca, phần chậm nhất là **agent IOC**, không phải agent hồ sơ. Ca nhiều IOC có 15 nhóm (120 IOC, 8 IOC mỗi nhóm) mà
  chỉ có 8 luồng, nên nhóm phải xếp hàng. Mỗi nhóm thường cần 2 lượt gọi (đọc evidence rồi nộp), có nhóm 5–6 lượt vì nộp bị
  từ chối do dẫn evidence chưa đọc.
- 79% evidence agent IOC yêu cầu đọc (1.256/1.593) nằm trong 3 dòng evidence đầu của chính IOC đó; 53% là dòng đầu.
- **Agent hồ sơ** dùng 7–14 bước, trong đó 5–7 bước đầu chỉ để gọi các bản tóm tắt cố định: `list_actions`,
  `get_impact_analysis`, `get_static_profile`, `get_family_expectations` (10/10 ca), `get_process_story` (9/10),
  `get_mitre_candidates` (8/10), `get_network_profiles` (10/10, tham số khác nhau).

Thay đổi (`ir_workspace/ai/analysis_agent.py`, `ir_workspace/ai/case_agent.py`):

- Mỗi nhóm IOC được gửi kèm dòng nguồn của 3 evidence đầu mỗi IOC (`PRELOAD_EVIDENCE`, đúng cách LLM một lượt vẫn làm), tính
  là đã đọc; agent vẫn gọi `get_evidence` được khi cần thêm.
- Agent hồ sơ nhận sẵn 7 bản tóm tắt trên trong tin nhắn mở đầu (`CASE_PRELOAD`). Chúng chạy qua đúng công cụ đó, cắt theo
  cùng giới hạn ký tự, và chỉ dòng nguồn còn hiện sau khi cắt mới tính là đã đọc, như khi agent tự gọi. Giới hạn bước giảm
  từ 16 xuống 10.
- Mọi nhóm IOC chạy cùng lúc: mặc định 15 luồng thay vì 8 (`MAX_PARALLEL`; `AGENT_PARALLEL` vẫn hạ được). Số lượt gọi
  không tăng, chỉ có nhiều request tới nhà cung cấp cùng lúc hơn.
- Nhãn prompt đổi thành `ioc-evidence-v7` và `case-agent-v5-*`, nên kết quả cũ trong cache không bị dùng lại.

Ước lượng dựng lại từ lần chạy đã lưu (`scripts/estimate_agent_rounds.py`,
`datasets/eval-2026-12/results/agent-rounds-estimate.md`): tổng lượt gọi của agent IOC 291 → 212, của agent hồ sơ
114 → 54; số lượt gọi nối tiếp dài nhất của agent IOC giảm ở 7/10 ca (wannacry-0: 10 → 6). Nhân thời gian đã đo với tỉ
lệ lượt gọi trên đường tới hạn, ca chậm nhất còn khoảng 39 giây (redline-9) và **không ca nào vượt 45 giây** (trước: 3/10).

- **Đây là ước lượng, chưa phải số đo.** Nó coi mọi lượt gọi tốn như nhau, trong khi lượt nộp kết quả viết dài hơn nhiều
  lượt đọc evidence; nó cũng giả định agent đọc đúng những gì nó đã đọc lần trước. Tin nhắn mở đầu dài hơn (thêm tối đa
  khoảng 20.000 ký tự mỗi nhóm IOC, khoảng 7 × 12.000 ký tự cho agent hồ sơ) có thể làm lượt đầu chậm hơn một chút. Muốn có số
  đo thật phải chạy lại AI Agent trên 10 ca (ở lần 15/12, agent chiếm 3,5 trong 4,5 triệu token của khoảng 0,77 USD, tức khoảng 0,6 USD), chưa chạy.
- Chất lượng chưa được đo lại. Nội dung agent được cho xem không đổi, chỉ đổi thời điểm, nhưng mô hình có thể dừng đọc sớm
  hơn khi đã có sẵn dữ liệu.
- 15 request đồng thời chưa được thử với DeepSeek; nếu nhà cung cấp giới hạn, đặt `AGENT_PARALLEL` thấp hơn.

## 6. Giới hạn

- Nhãn do một mô hình AI gán nháp; hai thành viên nhóm (Nguyễn Thành An, Vũ Văn Thông) đã rà. Hai ca đầu được rà độc
  lập, không phản đối nhãn nào; 8 ca thêm sau được rà chung, sửa 1 nhãn mức tác động. Không ai đề xuất thêm nhãn. Người rà là tác giả của hệ thống, không phải chuyên gia độc lập với dự án.
  Rubric vẫn do AI chấm đầu ra của AI.
- Ba cấu hình được so trên 2 ca, mỗi ca 2–3 lượt (lần 10/12), và trên 10 ca, mỗi ca 1 lượt (mục 5.16). LLM một lượt
  chỉ hoàn tất phần đánh giá hồ sơ ở 1/10 ca nên không đủ để kết luận về cấu hình này. Lượt lặp không phải mẫu độc lập;
  khoảng tin cậy Wilson chỉ mang tính mô tả.
- `redline-0` có nhãn `credential_theft` theo chức năng đã biết của họ (xác nhận bằng cấu hình trích được), lượt
  chạy sandbox không ghi lại việc đọc tệp trình duyệt.
- Đích không xác định được chủ sở hữu từ báo cáo không nằm trong `must_not_block`; chặn nhầm những đích này không bị đếm.
- Điểm chặn tính theo host: chặn một URL cụ thể và chặn cả máy chủ chứa nó được tính như nhau.
