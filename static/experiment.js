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
    + expLabels(data.labels) + expReviews(data);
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
