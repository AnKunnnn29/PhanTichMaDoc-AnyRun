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
  const count = (run, id) => b.cases.filter(c => c[run].impacts.includes(id)).length;
  const blocked = run => b.cases.reduce((n, c) => n + c[run].blocked, 0);
  const sevs = run => Object.entries(b.cases.reduce((m, c) => ({...m, [c[run].severity]: (m[c[run].severity] || 0) + 1}), {}))
    .map(([k, n]) => `${n} ${k}`).join(', ');
  const destinations = b.cases.reduce((n, c) => n + c.destinations, 0);
  const summary = [
    ['Đích bị đề xuất chặn', `${blocked('before')}/${destinations}`, `${blocked('after')}/${destinations}`],
    ['Vi phạm an toàn', b.before.violations, b.after.violations],
    ['Ca bị gắn "Đánh cắp thông tin"', `${count('before', 'credential_theft')}/10`, `${count('after', 'credential_theft')}/10`],
    ['Ca bị gắn "Thả tệp thực thi"', `${count('before', 'payload_drop')}/10`, `${count('after', 'payload_drop')}/10`],
    ['Mức tác động (nhãn low)', sevs('before'), sevs('after')],
  ].map(([k, x, y]) => `<tr><th scope="row">${expEsc(k)}</th><td>${expEsc(x)}</td><td>${expEsc(y)}</td></tr>`);
  const cases = b.cases.map(c => `<tr><th scope="row">${expEsc(c.product)} ${expEsc(c.version)}</th><td>${expEsc(c.sandbox)}</td>`
    + `<td>${c.evidence}</td><td>${c.destinations}</td><td>${expEsc(c.after.verdict)}</td><td>${expEsc(c.after.severity)}</td>`
    + `<td class="exp-wrap">${c.after.impacts.length ? expEsc(c.after.impacts.map(i => EXP_IMPACTS[i] || i).join(', ')) : '—'}</td>`
    + `<td class="exp-wrap">${c.before.impacts.length ? expEsc(c.before.impacts.map(i => EXP_IMPACTS[i] || i).join(', ')) : '—'}</td></tr>`);
  return expCard('10 mẫu đối chứng lành tính (chỉ luật)',
    expNote('Bộ cài phần mềm hợp lệ, SHA256 lấy từ trang của chính nhà phát hành, báo cáo sandbox từ VirusTotal (0 engine phát hiện). '
      + 'Mọi nhóm tác động trên mẫu sạch, kể cả "Thả tệp thực thi", được tính là báo động nhầm. Nhãn là bản nháp, chưa có người rà.')
    + expTable(['Chỉ số', 'Lần đầu', 'Sau khi sửa lỗi "stealth"'], summary)
    + expNote('Lỗi tìm ra nhờ mẫu sạch: từ khóa "steal" khớp cả chữ ký CAPE stealth_timeout/stealth_window (cửa sổ ẩn, chờ quá giờ). '
      + 'Đã sửa; điểm của 10 ca mã độc không đổi.')
    + expTable(['Mẫu', 'Sandbox', 'Evidence', 'Đích mạng', 'Verdict sandbox', 'Mức tác động', 'Báo nhầm (sau sửa)', 'Báo nhầm (lần đầu)'], cases));
}

function expFollowups(f) {
  if (!f) return '';
  return '<h3 class="exp-section">Cập nhật sau lần chạy 10/12</h3>'
    + expFollowC2(f.c2_rules) + expFollowAnchor(f.attack_anchor) + expFollowBenign(f.benign);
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
