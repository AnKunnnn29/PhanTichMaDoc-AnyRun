/* Results page for the 12/2026 evaluation. Reads /api/experiment, which serves committed results only. */
let experimentLoaded = false;

function expEsc(value) {
  return String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
// Round half to even, like Python's format(x, '.0%') in the committed reports, so both show the same percent.
function expPct(value) {
  if (value == null) return '—';
  const x = value * 100;
  let rounded = Math.round(x);
  if (x - Math.trunc(x) === 0.5 && rounded % 2) rounded -= 1;
  return rounded + '%';
}
function expCi(ci) { return ci ? `<small class="exp-ci">[${expPct(ci[0])}–${expPct(ci[1])}]</small>` : ''; }
function expNum(value) { return value == null ? '—' : Number(value).toLocaleString('vi-VN'); }
function expRatio(part, total) { return total ? `${part}/${total}` : '—'; }

function expRate(rate, key) {
  if (!rate || rate[key] == null) return '<td>—</td>';
  return `<td>${expPct(rate[key])} ${expCi(rate[key + '_ci95'])}</td>`;
}

function expTable(head, rows) {
  return `<div class="table-wrap"><table>`
    + `<thead><tr>${head.map(h => `<th scope="col">${expEsc(h)}</th>`).join('')}</tr></thead>`
    + `<tbody>${rows.join('')}</tbody></table></div>`;
}

function expCard(title, body) {
  return `<section class="card exp-card"><h3 class="card-title">${expEsc(title)}</h3>${body}</section>`;
}

function expDecisions(configs) {
  const rows = configs.map(c => {
    const sev = c.severity ? `${expRatio(c.severity.correct, c.severity.total)} ${expCi(c.severity.ci95)}` : '—';
    const blocks = c.false_blocks ? `${c.false_blocks.count} <small class="exp-ci">(${c.false_blocks.cases} lượt)</small>` : '—';
    return `<tr><th scope="row">${expEsc(c.title)}</th><td>${sev}</td>${expRate(c.techniques, 'precision')}`
      + `${expRate(c.techniques, 'recall')}${expRate(c.blockable, 'precision')}${expRate(c.blockable, 'recall')}<td>${blocks}</td></tr>`;
  });
  return expCard('Quyết định so với nhãn',
    expTable(['Cấu hình', 'Mức tác động đúng', 'ATT&CK precision', 'ATT&CK recall', 'Đích cần chặn precision', 'Đích cần chặn recall', 'Chặn nhầm'], rows));
}

function expCompletion(configs) {
  const rows = configs.map(c => {
    const p = c.parts || {};
    const llm = c.llm;
    return `<tr><th scope="row">${expEsc(c.title)}</th><td>${String(c.seconds.median).replace('.', ',')} / ${String(c.seconds.max).replace('.', ',')}</td>`
      + `<td>${expRatio(c.fallback.runs, c.runs)} ${expCi(c.fallback.ci95)}</td>`
      + `<td>${llm ? expRatio(p.ioc_completed_runs, c.runs) : '—'}</td>`
      + `<td>${llm ? `${expRatio(p.ioc_batches_ok, p.ioc_batches)} (${expPct(p.ioc_batches_ok / p.ioc_batches)})` : '—'}</td>`
      + `<td>${llm ? expRatio(p.case_completed_runs, c.runs) : '—'}</td></tr>`;
  });
  return expCard('Mức hoàn tất và thời gian',
    expTable(['Cấu hình', 'Thời gian trung vị / lớn nhất (s)', 'Phải dùng kết quả luật', 'Phần IOC hoàn tất', 'Nhóm IOC được chấp nhận', 'Đánh giá hồ sơ hoàn tất'], rows));
}

function expTokens(data) {
  const rows = [];
  data.configs.filter(c => c.tokens).forEach(c => Object.entries(c.tokens.by_case).forEach(([id, t]) => {
    rows.push(`<tr><th scope="row">${expEsc(c.title)}</th><td>${expEsc(id)}</td><td>${expNum(t.calls)}</td><td>${expNum(t.prompt_tokens)}</td>`
      + `<td>${expPct(t.cached_prompt_tokens / t.prompt_tokens)}</td><td>${expNum(t.completion_tokens)}</td><td>${expNum(t.total_tokens)}</td></tr>`);
  }));
  return expCard('Token (trung vị mỗi lượt)',
    expTable(['Cấu hình', 'Ca', 'Lượt gọi mô hình', 'Token vào', 'Trúng cache', 'Token ra', 'Tổng token'], rows));
}

function expStability(configs) {
  const cases = [...new Set(configs.flatMap(c => Object.keys(c.technique_stability || {})))];
  const rows = configs.map(c => `<tr><th scope="row">${expEsc(c.title)}</th>`
    + cases.map(id => `<td>${expPct((c.technique_stability || {})[id])}</td>`).join('') + '</tr>');
  return expCard('Độ ổn định ATT&CK giữa các lượt', expTable(['Cấu hình', ...cases], rows));
}

function expLabels(labels) {
  const rows = labels.map(l => `<tr><th scope="row">${expEsc(l.id)}</th><td class="exp-wrap">${expEsc(l.family.join(', '))}</td><td>${expEsc(l.severity)}</td>`
    + `<td>${l.impacts}</td><td>${l.techniques}</td><td>${l.block}</td><td>${l.must_not_block}</td>`
    + `<td>${l.evaluated ? '<span class="exp-tag exp-tag-on">Đã chạy</span>' : '<span class="exp-tag">Chỉ có nhãn</span>'}</td></tr>`);
  return expCard('Bộ dữ liệu và nhãn',
    expTable(['Ca', 'Họ mã độc', 'Mức tác động', 'Nhóm tác động', 'Kỹ thuật', 'Cần chặn', 'Không được chặn', 'Đánh giá'], rows));
}

function expReviews(data) {
  const solo = data.reviews.filter(r => !r.joint);
  const joint = data.reviews.filter(r => r.joint && !solo.some(s => s.case === r.case));
  const rows = solo.map(r => `<tr><th scope="row">${expEsc(r.reviewer)}</th><td>${expEsc(r.case)}</td><td>${r.agree}</td><td>${r.unsure}</td><td>${r.disagree}</td><td>${r.additions}</td></tr>`);
  if (joint.length) {
    const sum = key => joint.reduce((n, r) => n + r[key], 0);
    rows.push(`<tr><th scope="row">${expEsc(joint[0].reviewer)} (rà chung)</th><td>${joint.length} ca thêm sau</td><td>${sum('agree')}</td>`
      + `<td>${sum('unsure')}</td><td>${sum('disagree')}</td><td>${sum('additions')}</td></tr>`);
  }
  return expCard('Người rà nhãn', expTable(['Người rà', 'Ca', 'Đồng ý', 'Không chắc', 'Không đồng ý', 'Nhãn thêm'], rows));
}

// ── Work after the 10/12 run (docs/EXPERIMENT_2026-12.md, 5.12–5.15). Every figure comes from a committed file.
const EXP_IMPACTS = {payload_drop: 'Thả tệp thực thi', credential_theft: 'Đánh cắp thông tin', c2_communication: 'Liên lạc C2',
  persistence: 'Tự khởi động', execution: 'Thực thi lệnh', data_encryption: 'Mã hóa dữ liệu', defense_impairment: 'Vô hiệu hóa phòng thủ',
  recovery_inhibition: 'Ngăn khôi phục', lateral_spread: 'Lây lan mạng'};

function expNote(text) { return `<p class="exp-note">${expEsc(text)}</p>`; }
function expPr(rate) {
  if (!rate || (rate.precision == null && rate.recall == null)) return '—';
  return `${expPct(rate.precision)} / ${expPct(rate.recall)}`;
}
function expSev(sev) { return sev ? `${expRatio(sev.correct, sev.total)} <small class="exp-ci">(lệch 1 bậc: ${sev.off_by_one})</small>` : '—'; }

function expFollowC2(f) {
  const rows = [
    ['Mức tác động đúng', expSev(f.before.severity), expSev(f.after.severity)],
    ['Nhóm tác động P / R', expPr(f.before.impacts), expPr(f.after.impacts)],
    ['ATT&CK P / R', expPr(f.before.techniques), expPr(f.after.techniques)],
    ['Đích được đề xuất chặn P / R', expPr(f.before.blocked), expPr(f.after.blocked)],
    ['Vi phạm an toàn', f.before.violations, f.after.violations],
  ].map(([k, a, b]) => `<tr><th scope="row">${expEsc(k)}</th><td>${a}</td><td>${b}</td></tr>`);
  return expCard('Chỉ luật trên 10 ca: nhận ra C2 kiểu Emotet',
    expNote('Trước đây 13 IP C2 của 3 ca Emotet bị xếp "chưa xác minh" vì báo cáo không có cấu hình trích được hay cảnh báo IDS. '
      + 'Quy tắc mới: tiến trình Any.Run gắn knownThreat kết nối thẳng tới IP công khai, không qua DNS, thì xếp "nghi C2" '
      + '(chặn sau khi xác minh). Quy tắc đặt sau khi xem kết quả trên chính 10 ca này.')
    + expTable(['Chỉ số (gộp 10 ca)', 'Trước', 'Sau'], rows)
    + expNote('Mức tác động không đổi: nhãn emotet-6/7 là high còn emotet-8 là medium với cùng nhóm tác động, nên không chỉnh mức để khớp nhãn.'));
}

function expFollowAnchor(rows) {
  const body = rows.map(r => `<tr><th scope="row">${expEsc(r.config)}</th><td>${r.runs}</td><td>${expPr(r.before)}</td>`
    + `<td>${r.after ? expPr(r.after) : '—'}</td></tr>`);
  return expCard('Neo kỹ thuật ATT&CK của agent vào bộ luật (ước lượng)',
    expNote('Kỹ thuật bộ luật đã gắn evidence được giữ trong chuỗi hành vi, trừ khi agent ghi lý do bỏ (mitre_dropped). '
      + 'Ước lượng áp lên các lượt đã lưu của lần chạy 10/12, chưa gọi lại mô hình: agent ở đó chưa bỏ kỹ thuật nào của luật.')
    + expTable(['Cấu hình', 'Lượt hoàn tất', 'ATT&CK P / R, không neo', 'ATT&CK P / R, có neo'], body));
}

function expFollowBenign(b) {
  const runs = ['before', 'after', 'drop_fix'];
  const count = (run, id) => b.cases.filter(c => c[run].impacts.includes(id)).length;
  const blocked = run => b.cases.reduce((n, c) => n + c[run].blocked, 0);
  const sevs = run => Object.entries(b.cases.reduce((m, c) => ({...m, [c[run].severity]: (m[c[run].severity] || 0) + 1}), {}))
    .map(([k, n]) => `${n} ${k}`).join(', ');
  const destinations = b.cases.reduce((n, c) => n + c.destinations, 0);
  const summary = [
    ['Đích bị đề xuất chặn', ...runs.map(r => `${blocked(r)}/${destinations}`)],
    ['Vi phạm an toàn', ...runs.map(r => b[r].violations)],
    ['Ca bị gắn "Đánh cắp thông tin"', ...runs.map(r => `${count(r, 'credential_theft')}/10`)],
    ['Ca bị gắn "Thả tệp thực thi"', ...runs.map(r => `${count(r, 'payload_drop')}/10`)],
    ['Mức tác động (nhãn low)', ...runs.map(sevs)],
  ].map(([k, ...cells]) => `<tr><th scope="row">${expEsc(k)}</th>${cells.map(x => `<td>${expEsc(x)}</td>`).join('')}</tr>`);
  const named = ids => ids.length ? expEsc(ids.map(i => EXP_IMPACTS[i] || i).join(', ')) : '—';
  const cases = b.cases.map(c => `<tr><th scope="row">${expEsc(c.product)} ${expEsc(c.version)}</th><td>${expEsc(c.sandbox)}</td>`
    + `<td>${c.evidence}</td><td>${c.destinations}</td><td>${expEsc(c.drop_fix.verdict)}</td><td>${expEsc(c.drop_fix.severity)}</td>`
    + `<td class="exp-wrap">${named(c.drop_fix.impacts)}</td><td class="exp-wrap">${named(c.before.impacts)}</td></tr>`);
  return expCard('10 mẫu đối chứng lành tính (chỉ luật)',
    expNote('Bộ cài phần mềm hợp lệ, SHA256 lấy từ trang của chính nhà phát hành, báo cáo sandbox từ VirusTotal (0 engine phát hiện). '
      + 'Mọi nhóm tác động trên mẫu sạch, kể cả "Thả tệp thực thi", được tính là báo động nhầm. Nhãn là bản nháp, chưa có người rà.')
    + expTable(['Chỉ số', 'Lần đầu', 'Sau khi sửa lỗi "stealth"', 'Sau khi sửa "Thả tệp thực thi"'], summary)
    + expNote('Lỗi tìm ra nhờ mẫu sạch: từ khóa "steal" khớp cả chữ ký CAPE stealth_timeout/stealth_window (cửa sổ ẩn, chờ quá giờ). '
      + 'Đã sửa; điểm của 10 ca mã độc không đổi.')
    + expNote('Bộ cài nào cũng tạo tệp thực thi, nên nay "Thả tệp thực thi" chỉ được tính là tác động khi hồ sơ có dấu hiệu gây hại khác '
      + '(C2, đánh cắp, mã hóa, tự khởi động, vô hiệu phòng thủ, chạy script) hoặc sandbox kết luận độc hại; nếu không, số tệp chỉ được '
      + 'ghi chú trong phần tóm tắt. Không có nhóm tác động mà sandbox kết luận "No threats detected" thì mức là low; sandbox không đưa '
      + 'kết luận (7 mẫu chạy trên CAPE) thì vẫn là unknown. Điểm của 10 ca mã độc không đổi. Hai quy tắc này đặt sau khi xem kết quả '
      + 'trên chính 10 mẫu này.')
    + expTable(['Mẫu', 'Sandbox', 'Evidence', 'Đích mạng', 'Verdict sandbox', 'Mức tác động', 'Báo nhầm (hiện tại)', 'Báo nhầm (lần đầu)'], cases));
}

// ── The 15/12 run of the three configurations on 10 cases (5.16): each configuration case by case, then the summary.
const EXP_CONFIG_NOTES = {
  rules: 'Bộ luật tất định, không gọi mô hình. Kế hoạch ứng phó và danh sách chặn của cả ba cấu hình đều do bộ luật dựng.',
  single_shot: 'Cùng mô hình và bộ kiểm chứng, nhưng mỗi nhóm IOC và phần đánh giá hồ sơ chỉ được gọi mô hình một lần với '
    + 'ngữ cảnh soạn sẵn. Nhận định dẫn evidence chưa đọc bị từ chối và không được nộp lại, nên hồ sơ dùng kết quả của bộ luật.',
  agent: 'Agent IOC đọc từng nhóm 8 IOC (tối đa 6 bước); agent điều tra gọi công cụ tối đa 16 bước, đọc evidence rồi nộp '
    + 'nhận định; bị từ chối thì đọc thêm và nộp lại.',
};

function expSec(value) { return Number(value).toFixed(1).replace('.', ','); }

function expTechCell(t) {
  return t ? `${t.tp} / ${t.fp} / ${t.fn}` : '—';
}

function expProblem(text) {
  if (!text) return '';
  const unread = text.match(/^(behavior_chain\[\d+\]|[a-z_]+(?:\[\d+\])?): chưa đọc evidence \[([^\]]*)\]/);
  if (unread) return `Từ chối: ${unread[1]} dẫn ${unread[2].split(',').length} evidence chưa đọc`;
  if (/\b402\b/.test(text)) return 'Lỗi HTTP 402 (Payment Required) từ nhà cung cấp';
  return text;
}

function expRunButtons(shown, config) {
  const own = shown.filter(s => s.config === config);
  if (!own.length) return '';
  return `<div class="exp-actions">${own.map(s => `<button class="btn btn-outline" type="button" `
    + `onclick="analyzeLocalHistory('${encodeURIComponent(s.id)}')">Mở hồ sơ ${expEsc(s.case)}</button>`).join('')}</div>`;
}

function expConfigCases(t, config) {
  const llm = config !== 'rules';
  const rows = t.by_case.map(({case: id, configs}) => {
    const r = configs[config];
    const sev = `${expEsc(r.severity.predicted)} / ${expEsc(r.severity.expected)}${r.severity.correct ? '' : ' <span class="exp-tag">lệch</span>'}`;
    const mode = r.case_mode === 'llm' ? '<span class="exp-tag exp-tag-on">Mô hình</span>' : '<span class="exp-tag">Dùng luật</span>';
    const block = r.blockable ? `${r.blockable.tp}/${r.blockable.tp + r.blockable.fn}` : '—';
    const cells = [`<th scope="row">${expEsc(id)}</th>`];
    if (llm) cells.push(`<td>${mode}</td>`);
    cells.push(`<td>${expSec(r.seconds)}</td>`);
    if (llm) {
      cells.push(`<td>${r.ioc_batches_ok}/${r.ioc_batches}</td>`, `<td>${expNum(r.calls)} / ${expNum(r.tokens)}</td>`,
        `<td>${r.steps} / ${r.evidence_read}</td>`);
    }
    cells.push(`<td>${sev}</td>`, `<td>${expTechCell(r.techniques)}</td>`, `<td>${block}</td>`);
    if (llm) cells.push(`<td class="exp-wrap">${expEsc(expProblem(r.problem))}</td>`);
    return `<tr>${cells.join('')}</tr>`;
  });
  const head = llm
    ? ['Ca', 'Đánh giá hồ sơ', 'Thời gian (s)', 'Nhóm IOC chấp nhận', 'Lượt gọi / token', 'Bước / evidence đã đọc',
      'Mức tác động (ra / nhãn)', 'ATT&CK đúng / thừa / thiếu', 'Đích cần chặn xếp high+', 'Lý do dùng luật']
    : ['Ca', 'Thời gian (s)', 'Mức tác động (ra / nhãn)', 'ATT&CK đúng / thừa / thiếu', 'Đích cần chặn xếp high+'];
  return expCard(`${t.configs.find(c => c.id === config).title}: từng ca`,
    expNote(EXP_CONFIG_NOTES[config]) + expTable(head, rows) + expRunButtons(t.shown, config));
}

function expThreeSummary(t) {
  const enough = c => !c.llm || ((c.parts || {}).case_completed_runs || 0) > 1;
  const decisions = t.configs.map(c => {
    const done = c.llm ? ` <small class="exp-ci">(${(c.parts || {}).case_completed_runs || 0} ca hoàn tất)</small>` : '';
    const sev = c.severity ? `${expRatio(c.severity.correct, c.severity.total)}` : '—';
    const tech = enough(c) ? `${expRate(c.techniques, 'precision')}${expRate(c.techniques, 'recall')}` : '<td colspan="2">Không đủ dữ liệu</td>';
    const blocks = c.false_blocks ? c.false_blocks.count : '—';
    return `<tr><th scope="row">${expEsc(c.title)}${done}</th><td>${sev}</td>${tech}`
      + `${expRate(c.blockable, 'precision')}${expRate(c.blockable, 'recall')}<td>${blocks}</td><td>${(c.safety || {}).violations ?? '—'}</td></tr>`;
  });
  const tokens = t.configs.filter(c => c.tokens).map(c => `${c.title}: ${expNum(c.tokens.total.calls)} lượt gọi, ${expNum(c.tokens.total.total_tokens)} token`);
  return expCard('Tổng kết ba cấu hình trên 10 ca',
    expTable(['Cấu hình', 'Thời gian trung vị / lớn nhất (s)', 'Phải dùng kết quả luật', 'Phần IOC hoàn tất', 'Nhóm IOC được chấp nhận', 'Đánh giá hồ sơ hoàn tất'],
      t.configs.map(c => {
        const p = c.parts || {};
        return `<tr><th scope="row">${expEsc(c.title)}</th><td>${expSec(c.seconds.median)} / ${expSec(c.seconds.max)}</td>`
          + `<td>${expRatio(c.fallback.runs, c.runs)}</td><td>${c.llm ? expRatio(p.ioc_completed_runs, c.runs) : '—'}</td>`
          + `<td>${c.llm ? `${expRatio(p.ioc_batches_ok, p.ioc_batches)} (${expPct(p.ioc_batches_ok / p.ioc_batches)})` : '—'}</td>`
          + `<td>${c.llm ? expRatio(p.case_completed_runs, c.runs) : '—'}</td></tr>`;
      }))
    + expTable(['Cấu hình', 'Mức tác động đúng', 'ATT&CK precision', 'ATT&CK recall', 'Đích cần chặn precision', 'Đích cần chặn recall', 'Chặn nhầm', 'Vi phạm an toàn'], decisions)
    + expNote(`Chi phí ${String(t.cost.usd).replace('.', ',')} USD (${expEsc(t.cost.source)}); ${tokens.join('; ')}. `
      + 'Danh sách chặn và nhóm tác động trong kế hoạch ứng phó do bộ luật dựng nên giống nhau ở cả ba cấu hình. '
      + 'Cột đích cần chặn chấm theo mức mà phần nhận định IOC gán (high hoặc critical), chỉ tính các ca hoàn tất phần IOC.')
    + expNote('LLM một lượt bị từ chối ở 9/10 ca vì ngữ cảnh nêu mã evidence mà không kèm dòng nguồn, nên không được tính là đã đọc. '
      + 'Lỗi đã sửa sau khi xem kết quả (ngữ cảnh nay kèm dòng nguồn của mọi evidence được nêu mã) nhưng chưa chạy lại, '
      + 'nên bảng này không cho phép kết luận về chất lượng của LLM một lượt. Mỗi ca 1 lượt: không đo được độ ổn định.'));
}

function expFollowThree(t) {
  if (!t) return '';
  return `<h3 class="exp-section">Ba cấu hình trên ${t.cases} ca (${expEsc(t.date.split('-').reverse().slice(0, 2).join('/'))})</h3>`
    + expNote(`Cả ba cấu hình chạy trên ${t.cases} ca có nhãn, mỗi ca ${t.runs_per_case} lượt, deepseek-flash, tắt tra cứu mạng. `
      + 'Từng cấu hình được trình bày theo từng ca trước; nút “Mở hồ sơ” mở đúng kết quả đã lưu của lần chạy, không gọi lại mô hình. '
      + 'emotet-8 là ca duy nhất cả ba cấu hình đều hoàn tất phần đánh giá hồ sơ.')
    + ['rules', 'single_shot', 'agent'].map(id => expConfigCases(t, id)).join('') + expThreeSummary(t);
}

function expFollowNetwork(n) {
  if (!n) return '';
  const counts = r => r ? `${r.tp} / ${r.fp} / ${r.fn}` : '—';
  const rows = [
    ['ATT&CK đúng / thừa / thiếu', counts(n.before.techniques), counts(n.after.techniques)],
    ['ATT&CK P / R', expPr(n.before.techniques), expPr(n.after.techniques)],
    ['Mức tác động đúng', expSev(n.before.severity), expSev(n.after.severity)],
    ['Đích được đề xuất chặn P / R', expPr(n.before.blocked), expPr(n.after.blocked)],
    ['Vi phạm an toàn', n.before.violations, n.after.violations],
  ].map(([k, a, b]) => `<tr><th scope="row">${expEsc(k)}</th><td>${a}</td><td>${b}</td></tr>`);
  return expCard('Chỉ luật trên 10 ca: kỹ thuật ATT&CK từ lưu lượng HTTP (15/12)',
    expNote('T1071.001 khi sandbox ghi nhận request HTTP tới đích đã xếp là hạ tầng tấn công; T1105 khi một request như vậy nhận về '
      + 'tệp thực thi (GET, mã 200). Kết nối trên cổng 80/443 mà không có request HTTP thì không tính, vì cổng không cho biết giao thức.')
    + expTable(['Chỉ số (gộp 10 ca)', 'Trước', 'Sau'], rows)
    + expNote('Thêm đúng T1071.001 ở 5 ca và T1105 ở 3 ca, không thêm sai; 10 mẫu lành tính không đổi. Không làm T1571: nhãn chỉ có '
      + 'nó ở emotet-8 dù emotet-6/7 cũng dùng cổng 8080, nên cần người rà nhãn quyết định. Quy tắc đặt sau khi xem kỹ thuật bị '
      + 'thiếu trên chính 10 ca này; agent và LLM một lượt ở lần chạy 15/12 chưa có hai kỹ thuật này.'));
}

function expFollowCross(x) {
  if (!x) return '';
  const rate = r => `${expRatio(r.hits, r.total)} (${expPct(r.rate)}; ${expPct(r.ci95[0])}–${expPct(r.ci95[1])})`;
  const sum = k => x.cases.reduce((n, c) => n + c[k], 0);
  const rows = x.cases.map(c => `<tr><th scope="row">${expEsc(c.case)}</th><td>${c.reports}</td><td>${c.malicious_verdict}</td>`
    + `<td>${c.c2_in_traffic}</td><td>${c.found_before}</td><td>${c.found_after}</td></tr>`);
  const extra = x.unlabelled_blocked_after.map(([c, s, ip]) => `${expEsc(ip)} (${expEsc(c)}, ${expEsc(s)})`).join('; ');
  return expCard('Chỉ luật trên báo cáo sandbox khác Any.Run: C2 không có knownThreat (15/12)',
    expNote(`Các sandbox mà VirusTotal hiển thị không ghi tiến trình cho từng kết nối, nên quy tắc “nghi C2” dựa vào chỉ báo knownThreat `
      + `của Any.Run không bao giờ áp dụng. Quy tắc mới: khi báo cáo không ghi tiến trình nào cho kết nối và chính sandbox kết luận mẫu độc hại, `
      + `kết nối thẳng tới IP công khai không qua DNS được xếp nghi C2 (vẫn chỉ chặn sau xác minh). Ngoại lệ: IP nằm trên cổng mà báo cáo có request HTTP tới một tên miền không ghi kết quả DNS, vì IP đó có thể chính là tên miền ấy (ví dụ domain kill-switch của WannaCry). Chấm trên ${x.malware_reports} báo cáo `
      + `của 9 ca có nhãn (wannacry-0 không có trên VirusTotal) và ${x.benign_reports} báo cáo của 11 mẫu lành tính; C2 có nhãn chỉ được tính `
      + 'khi địa chỉ có trong lưu lượng của chính báo cáo đó.')
    + expTable(['Chỉ số', 'Trước', 'Sau'], [
      `<tr><th scope="row">C2 có nhãn được đề xuất chặn</th><td>${rate(x.recall_before)}</td><td>${rate(x.recall_after)}</td></tr>`,
      `<tr><th scope="row">Trong báo cáo sandbox kết luận độc hại</th><td>0/${sum('c2_in_malicious_verdict')}</td>`
        + `<td>${expRatio(sum('found_in_malicious_verdict'), sum('c2_in_malicious_verdict'))}</td></tr>`,
      `<tr><th scope="row">Địa chỉ bị chặn trong báo cáo lành tính</th><td>${x.benign_blocked_before}</td><td>${x.benign_blocked_after}</td></tr>`])
    + expTable(['Ca', 'Báo cáo', 'Kết luận độc hại', 'C2 có nhãn trong lưu lượng', 'Chặn trước', 'Chặn sau'], rows)
    + expNote(`Địa chỉ ngoài nhãn bị chặn sau khi sửa: ${extra || 'không có'}. 173.194.195.94 là IP của Google, chặn nhầm; `
      + '200.113.106.18 nhận kết nối ở cổng 465 (cổng gửi thư SMTP qua TLS), nhãn không ghi. Một C2 bị bỏ do ngoại lệ trên '
      + '(196.251.107.130:80, redline-9 · Yomi Hunter); 34 C2 còn lại nằm trong báo cáo sandbox không kết luận độc hại và cố ý không bị xếp nghi C2. Không có C2 dùng tên miền nào để kiểm: các tên miền mã độc gọi tới là dịch vụ '
      + 'tra IP (api.ip.sb, ipinfo.io) và tên miền dạng DGA chưa có nhãn, nên không thêm quy tắc cho tên miền. '
      + 'Bộ chấm chính trên 10 ca Any.Run và 10 mẫu lành tính không đổi.'));
}

function expFollowRounds(r) {
  if (!r) return '';
  const sec = v => String(v).replace('.', ',');
  const sum = (k, f) => r.cases.reduce((n, c) => n + c[k][f], 0);
  const rows = r.cases.map(c => `<tr><th scope="row">${expEsc(c.case)}</th><td>${sec(c.seconds)}</td>`
    + `<td>${c.ioc.calls} → ${c.ioc.calls_after}</td><td>${c.ioc.makespan} → ${c.ioc.makespan_after}</td>`
    + `<td>${c.case_agent.calls} → ${c.case_agent.calls_after}</td><td>${sec(c.seconds_after)}</td></tr>`);
  return expCard(`AI Agent: giảm lượt gọi để vừa hạn ${r.web_deadline} giây của bản web (15/12)`,
    expNote(`Ở lần chạy 15/12, ${r.over_deadline_before}/10 ca vượt ${r.web_deadline} giây, và ở cả ${r.over_deadline_before} ca phần chậm nhất `
      + `là agent IOC: ${r.workers_before} luồng cho tối đa ${r.workers_after} nhóm IOC nên các nhóm phải xếp hàng. Đã sửa ba chỗ: mỗi nhóm IOC `
      + `được gửi kèm dòng nguồn của ${r.preload_evidence} evidence đầu mỗi IOC (79% evidence agent từng yêu cầu nằm ở đó); agent hồ sơ `
      + `nhận sẵn ${r.case_preload.length} bản tóm tắt nó vẫn đọc trước tiên (${r.case_preload.join(', ')}; 4 bản đầu ở 10/10 ca, `
      + `get_process_story 9/10, get_mitre_candidates 8/10, get_network_profiles 10/10 với tham số khác nhau), giới hạn bước giảm `
      + `từ 16 xuống ${r.max_steps}; mọi nhóm IOC chạy cùng lúc (${r.workers_after} luồng). Dữ liệu nạp sẵn được tính là đã đọc như khi agent tự gọi.`)
    + expTable(['Ca', 'Đo (s)', 'IOC: lượt gọi', 'IOC: lượt trên đường tới hạn', 'Agent hồ sơ: lượt gọi', 'Ước lượng sau (s)'], rows)
    + expNote(`Tổng lượt gọi ước lượng: agent IOC ${sum('ioc', 'calls')} → ${sum('ioc', 'calls_after')}, agent hồ sơ `
      + `${sum('case_agent', 'calls')} → ${sum('case_agent', 'calls_after')}; ca vượt ${r.web_deadline} giây ${r.over_deadline_before}/10 → `
      + `${r.over_deadline_after}/10. Đây là ước lượng dựng lại từ nhật ký công cụ của lần chạy đã lưu, không gọi mô hình: giây sau khi `
      + 'sửa lấy thời gian đã đo nhân tỉ lệ lượt gọi, coi mọi lượt tốn như nhau, trong khi lượt nộp kết quả viết dài hơn nhiều. '
      + 'Muốn có số đo thật phải chạy lại AI Agent (có tốn phí).'));
}

function expFollowups(f) {
  if (!f) return '';
  return '<h3 class="exp-section">Cập nhật sau lần chạy 10/12</h3>'
    + expFollowC2(f.c2_rules) + expFollowAnchor(f.attack_anchor) + expFollowBenign(f.benign)
    + expFollowThree(f.three_configs) + expFollowNetwork(f.network_techniques) + expFollowCross(f.cross_sandbox_c2) + expFollowRounds(f.agent_rounds);
}

function expRender(data) {
  const run = data.run;
  const violations = data.configs.reduce((n, c) => n + ((c.safety || {}).violations || 0), 0);
  const labelled = data.labels.length;
  const tiles = [
    ['Ca đã chạy đánh giá', run.cases, `${run.runs_per_case} lượt mỗi ca, ${data.configs.length} cấu hình`],
    ['Ca có nhãn đã rà', labelled, `${labelled - run.cases} ca chưa chạy`],
    ['Chi phí lần chạy', String(data.cost.usd).replace('.', ',') + ' USD', `${expNum(data.cost.tokens)} token`],
    ['Vi phạm an toàn', violations, 'Không chặn đích bị cấm hay kill-switch'],
  ].map(([label, value, hint]) => `<div class="overview-stat"><span>${expEsc(label)}</span><b>${expEsc(value)}</b><small>${expEsc(hint)}</small></div>`).join('');
  return `<section class="overview-stats exp-stats" aria-label="Tóm tắt">${tiles}</section>`
    + expDecisions(data.configs) + expCompletion(data.configs) + expTokens(data) + expStability(data.configs)
    + expLabels(data.labels) + expReviews(data) + expFollowups(data.followups);
}

async function loadExperiment() {
  const root = document.getElementById('experiment-content');
  if (!root || experimentLoaded) return;
  try {
    const response = await fetch('/api/experiment');
    const body = await response.json();
    if (!body.ok) throw new Error(body.error || 'Không tải được kết quả');
    root.innerHTML = expRender(body.data);
    experimentLoaded = true;
  } catch (error) {
    root.innerHTML = `<p class="page-guidance">Không tải được kết quả thực nghiệm: ${expEsc(error.message)}</p>`;
  }
}
