const investigationGroups = [
  { label: 'Tiến trình', types: ['process'] },
  { label: 'Tệp', types: ['file'] },
  { label: 'Registry', types: ['registry'] },
  { label: 'Mạng', types: ['ip', 'domain', 'url', 'alert'] },
  { label: 'Chữ ký hành vi', types: ['behavior'] },
];

function renderInvestigation(data, riskScore) {
  const root = document.getElementById('case-investigation');
  if (!root) return;
  root.replaceChildren();
  const add = (parent, tag, text, className) => {
    const element = document.createElement(tag);
    if (text != null) element.textContent = text;
    if (className) element.className = className;
    parent.append(element);
    return element;
  };
  const button = (parent, label, handler, className) => {
    const control = add(parent, 'button', label, className);
    control.type = 'button';
    control.addEventListener('click', handler);
    return control;
  };
  const rows = data.evidence_bundle?.evidence || [];
  const lookup = new Map(rows.map(row => [row.id, row]));
  const groups = investigationGroups.map(group => ({
    ...group, rows: rows.filter(row => group.types.includes(row.type)),
  }));
  const relations = (data.behavior_chain?.relations || [])
    .filter(edge => lookup.has(edge.source) && lookup.has(edge.target));
  const events = new Map((data.behavior_chain?.events || []).map(event => [event.evidence, event]));
  const impacts = data.impact_analysis?.categories || [];
  const pdfExcerpt = rows.find(row => row.context?.source_pdf)?.context.source_pdf;
  const title = add(root, 'header', null, 'investigation-header');
  const name = add(title, 'div');
  add(name, 'p', data.source?.startsWith('demo:') ? 'Hồ sơ mô phỏng' : pdfExcerpt ? 'Trích đoạn báo cáo PDF' : 'Hồ sơ phân tích', 'investigation-meta');
  add(name, 'h3', data.playbook?.malware_name || data.threat?.threat_name || 'Chưa phân loại');
  add(name, 'p', data.file?.name || 'Báo cáo sandbox', 'investigation-meta');
  if (pdfExcerpt) add(name, 'p', pdfExcerpt, 'investigation-meta');
  const verdict = add(title, 'div', null, 'investigation-verdict');
  const verdictText = data.threat?.verdict || 'Chưa có kết luận';
  const badge = add(verdict, 'strong', verdictText, 'verdict-badge');
  badge.dataset.tone = /malicious/i.test(verdictText) ? 'bad' : /suspicious/i.test(verdictText) ? 'warn' : 'none';
  const pending = data.playbook?.actions?.filter(action => action.status === 'pending').length;
  const figures = add(verdict, 'div', null, 'verdict-figures');
  const figure = (value, label) => {
    const box = add(figures, 'div');
    add(box, 'b', value);
    add(box, 'span', label);
  };
  figure(Number.isFinite(riskScore) ? `${riskScore}` : '–', 'Điểm rủi ro /100');
  if (pending != null) figure(pending, 'Chờ xem xét');
  if (Number.isFinite(riskScore)) {
    const bar = add(verdict, 'div', null, 'verdict-bar');
    bar.setAttribute('aria-hidden', 'true');
    bar.style.setProperty('--score', `${Math.max(0, Math.min(100, riskScore))}%`);
  }

  renderAgentWorkbench(root, data);
  const layout = add(root, 'div', null, 'investigation-layout');
  const flow = add(layout, 'section', null, 'investigation-flow');
  add(flow, 'h3', 'Sơ đồ hành vi');
  add(flow, 'p', 'Chọn một quan hệ hoặc dấu vết để xem nguồn. Thứ tự hiển thị dựa trên báo cáo.', 'investigation-meta');
  const graph = add(flow, 'div', null, 'investigation-graph');
  const detail = add(layout, 'section', null, 'investigation-detail');
  const detailHeading = add(detail, 'h3', 'Bằng chứng đang xem');
  detailHeading.tabIndex = -1;
  const selection = add(detail, 'div', null, 'investigation-selection');
  selection.setAttribute('aria-live', 'polite');

  function addSources(container, ids) {
    const sources = [...new Set(ids)].map(id => lookup.get(id)).filter(Boolean);
    if (!sources.length) add(container, 'p', 'Báo cáo chưa có dòng bằng chứng liên kết.');
    for (const row of sources) {
      const item = add(container, 'div', null, 'investigation-source');
      add(item, 'code', row.value);
      const timestamp = events.get(row.id)?.timestamp;
      if (timestamp != null) add(item, 'p', `Mốc do nguồn cung cấp · ${timestamp}`, 'investigation-meta');
      if (row.context?.source_pdf && row.context?.source_page) {
        add(item, 'p', `${row.context.source_pdf} · Trang ${row.context.source_page}`, 'investigation-meta');
      }
      add(item, 'p', [row.source_id, row.source_path].filter(Boolean).join(' '), 'investigation-meta');
      if (row.source_lines?.length) add(item, 'p', `Dòng ${row.source_lines.join(', ')}`, 'investigation-meta');
    }
  }

  function showEvidence(label, ids, status) {
    selection.replaceChildren();
    add(selection, 'strong', label);
    if (status) add(selection, 'p', status, 'investigation-meta');
    addSources(selection, ids);
  }

  const processLabel = row => row.context?.pid == null ? row.value : `${row.value} · PID ${row.context.pid}`;
  function showProcess(row) {
    showEvidence(processLabel(row), [row.id], 'Tiến trình trong báo cáo');
    const linked = relations.filter(edge => edge.source === row.id && edge.assessment_status === 'reported');
    add(selection, 'h4', `Dấu vết có liên kết · ${linked.length}`, 'investigation-process-title');
    if (!linked.length) {
      add(selection, 'p', 'Dữ liệu đầu vào chưa có dấu vết được nguồn liên kết với tiến trình này.', 'investigation-meta');
    }
    for (const edge of linked) {
      const target = lookup.get(edge.target);
      const item = add(selection, 'details', null, 'investigation-process-link');
      add(item, 'summary', `${target.type === 'process' ? 'Tiến trình con' : groups.find(group => group.types.includes(target.type))?.label || 'Dấu vết'} · ${target.value}`);
      addSources(item, edge.evidence_ids || [edge.source, edge.target]);
    }
  }

  const chart = add(detail, 'div', null, 'investigation-chart');
  add(chart, 'h3', 'Bằng chứng theo nhóm');
  const count = Math.max(1, ...groups.map(group => group.rows.length));
  const filters = [];
  let activeGroup = null;
  let visible = 5;
  let selectedControl;
  const graphStatus = add(flow, 'p', null, 'investigation-meta');
  graphStatus.setAttribute('role', 'status');
  const controls = add(flow, 'div', null, 'investigation-controls');
  const processGroup = groups.find(group => group.types.includes('process'));
  const viewProcesses = button(controls, 'Xem theo tiến trình', () => filter(processGroup), 'btn btn-outline');
  viewProcesses.disabled = !processGroup.rows.length;
  const previous = button(controls, 'Trước', () => selectedControl?.previousElementSibling?.click(), 'btn btn-outline');
  const next = button(controls, 'Tiếp', () => {
    const following = selectedControl?.nextElementSibling;
    if (following) following.click();
    else if (!more.hidden) {
      visible += 5;
      showGraph(false);
      selectedControl?.nextElementSibling?.click();
    }
  }, 'btn btn-outline');
  const more = button(controls, 'Xem thêm', () => { visible += 5; showGraph(false); }, 'btn btn-outline');

  function showGraph(reset) {
    if (reset) { visible = 5; graph.replaceChildren(); selectedControl = null; }
    const edges = activeGroup ? [] : relations;
    const artifacts = activeGroup?.rows || (edges.length ? [] : groups.flatMap(group => group.rows));
    const items = edges.length ? edges : artifacts;
    previous.disabled = !selectedControl?.previousElementSibling;
    next.disabled = !selectedControl || (!selectedControl.nextElementSibling && graph.children.length >= items.length);
    graphStatus.textContent = `${Math.min(visible, items.length)}/${items.length} ${edges.length ? 'quan hệ' : activeGroup === processGroup ? 'tiến trình' : 'dấu vết'}`;
    if (!items.length) add(graph, 'p', 'Hồ sơ chưa có dấu vết để dựng sơ đồ.', 'investigation-meta');
    const firstNew = graph.children.length;
    items.slice(firstNew, visible).forEach((item, offset) => {
      const from = edges.length ? lookup.get(item.source) : null;
      const to = edges.length ? lookup.get(item.target) : item;
      const status = from
        ? (item.assessment_status === 'inferred' ? 'Quan hệ suy luận' : 'Quan hệ do nguồn ghi nhận')
        : groups.find(group => group.types.includes(to.type))?.label;
      const control = button(graph, null, () => {
        selectedControl?.setAttribute('aria-pressed', 'false');
        control.setAttribute('aria-pressed', 'true');
        selectedControl = control;
        previous.disabled = firstNew + offset === 0;
        next.disabled = firstNew + offset === items.length - 1;
        if (to.type === 'process' && !from) showProcess(to);
        else showEvidence(to.value, from ? item.evidence_ids || [from.id, to.id] : [to.id], status);
      }, 'investigation-node');
      control.setAttribute('aria-pressed', 'false');
      const path = add(control, 'span', null, 'investigation-path');
      if (from) {
        add(path, 'span', from.value);
        add(path, 'span', '→', 'investigation-arrow');
      }
      add(path, 'span', to.type === 'process' ? processLabel(to) : to.value);
      add(control, 'small', status);
    });
    more.hidden = items.length <= visible;
    if (reset && items.length) graph.firstElementChild.click();
    if (reset && !items.length) showEvidence('Chưa có bằng chứng để hiển thị', []);
  }

  const all = button(chart, 'Xem sơ đồ tổng hợp', () => filter(null), 'investigation-reset');
  all.setAttribute('aria-pressed', 'true');
  for (const group of groups) {
    const control = button(chart, null, () => filter(group), 'investigation-bar');
    control.disabled = !group.rows.length;
    control.setAttribute('aria-pressed', 'false');
    add(control, 'span', group.label);
    const meter = add(control, 'span', null, 'investigation-track');
    meter.setAttribute('aria-hidden', 'true');
    add(meter, 'span').style.width = `${group.rows.length / count * 100}%`;
    add(control, 'b', group.rows.length);
    filters.push([group, control]);
  }

  function filter(group) {
    activeGroup = group;
    viewProcesses.setAttribute('aria-pressed', String(group === processGroup));
    all.setAttribute('aria-pressed', String(!group));
    for (const [candidate, control] of filters) {
      control.setAttribute('aria-pressed', String(candidate === group));
    }
    showGraph(true);
  }

  showGraph(true);
  const impactSection = add(root, 'section', null, 'investigation-impact');
  const impactHeader = add(impactSection, 'div', null, 'investigation-impact-heading');
  add(impactHeader, 'h3', 'Ảnh hưởng và ứng cứu');
  button(impactHeader, 'Mở kế hoạch khắc phục', () => goToResult('playbook'), 'btn btn-outline');
  if (data.data_completeness?.missing?.length) {
    add(impactSection, 'p', `Dữ liệu còn thiếu · ${data.data_completeness.missing.join(', ')}`, 'investigation-meta');
  }
  if (!impacts.length) {
    add(impactSection, 'p', data.impact_analysis?.summary || 'Hồ sơ chưa có đánh giá ảnh hưởng.', 'investigation-meta');
  }
  const severityLabels = { critical: 'Nghiêm trọng', high: 'Cao', medium: 'Trung bình', low: 'Thấp', info: 'Thông tin' };
  function showImpactSources(label, ids, status) {
    showEvidence(label, ids, status);
    detailHeading.focus();
  }
  for (const [index, impact] of impacts.entries()) {
    const item = add(impactSection, 'details', null, 'investigation-impact-item');
    item.open = index === 0;
    const caption = add(item, 'summary');
    add(caption, 'strong', impact.title);
    add(caption, 'span', severityLabels[impact.severity] || 'Chưa xác định', 'investigation-severity');
    const body = add(item, 'div', null, 'investigation-impact-body');
    if (impact.facts?.length) {
      add(body, 'h4', 'Dấu hiệu ghi nhận');
      const facts = add(body, 'ul');
      for (const fact of impact.facts) add(facts, 'li', fact);
    }
    if (impact.impact) {
      add(body, 'h4', 'Ảnh hưởng có thể xảy ra');
      add(body, 'p', impact.impact);
    }
    if (impact.response_hint) {
      add(body, 'h4', 'Bước xác minh và xử lý');
      add(body, 'p', impact.response_hint);
    }
    const refs = (impact.evidence_ids || []).filter(id => lookup.has(id));
    if (refs.length) button(body, `Xem ${refs.length} bằng chứng`, () => {
      showImpactSources(impact.title, refs, 'Bằng chứng liên kết với đánh giá ảnh hưởng');
    }, 'btn btn-outline');
  }
  const agentImpact = data.case_agent?.assessment?.impact;
  const agentRefs = (agentImpact?.evidence_ids || []).filter(id => lookup.has(id));
  if (data.case_agent?.mode === 'llm' && agentImpact?.summary && agentRefs.length) {
    const item = add(impactSection, 'details', null, 'investigation-impact-item');
    item.open = !impacts.length;
    add(item, 'summary', 'Nhận định AI cần xác minh');
    const body = add(item, 'div', null, 'investigation-impact-body');
    add(body, 'p', agentImpact.summary);
    button(body, `Xem ${agentRefs.length} bằng chứng`, () => {
      showImpactSources('Nguồn của nhận định AI', agentRefs, 'Nhận định cần đối chiếu với báo cáo');
    }, 'btn btn-outline');
  }
}
