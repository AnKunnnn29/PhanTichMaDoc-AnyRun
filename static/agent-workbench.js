function renderAgentWorkbench(root, data) {
  const agent = data.case_agent;
  const assessment = agent?.assessment;
  if (!assessment) return;

  const add = (parent, tag, value, className) => {
    const element = document.createElement(tag);
    if (value != null) element.textContent = value;
    if (className) element.className = className;
    parent.append(element);
    return element;
  };
  const severity = { unknown: 'Chưa xác định', low: 'Thấp', medium: 'Trung bình', high: 'Cao', critical: 'Nghiêm trọng' };
  const status = { reported: 'Theo báo cáo', observed: 'Dữ kiện quan sát', signature: 'Chữ ký sandbox', hypothesis: 'Giả thuyết', inference: 'Suy luận' };
  const decisions = { recommend: 'Đề xuất thực hiện', defer: 'Hoãn để xác minh', not_applicable: 'Không áp dụng' };
  const review = { pending: 'Chờ chuyên viên duyệt', approved: 'Đã duyệt', rejected: 'Đã từ chối', changes_requested: 'Cần bổ sung' };
  const tools = { get_evidence: 'Đọc bằng chứng', submit_assessment: 'Nộp nhận định', fallback: 'Chuyển sang quy tắc' };
  const evidence = new Map((data.evidence_bundle?.evidence || []).map(row => [row.id, row]));
  const actions = new Map((data.playbook?.actions || []).map(action => [action.id, action]));
  const modes = {
    llm: agent.model ? `Đã hoàn tất · ${agent.model}` : 'AI đã hoàn tất',
    fallback: 'AI chưa hoàn tất · Dùng quy tắc',
    rule_based: 'Đang dùng quy tắc',
    partial: 'AI hoàn tất một phần',
  };
  const stages = assessment.behavior_chain || [];
  const narrative = assessment.attack_narrative || [];
  const plan = assessment.action_plan || [];
  const trace = agent.tool_trace || [];
  const readCount = new Set(agent.evidence_read || []).size;
  const section = add(root, 'section', null, 'agent-workbench');
  section.setAttribute('aria-label', 'AI Agent điều tra');
  const header = add(section, 'header', null, 'agent-workbench-header');
  add(header, 'h3', 'AI Agent điều tra');
  const badge = add(header, 'span', modes[agent.mode] || 'Chưa có trạng thái', 'agent-workbench-badge');
  badge.dataset.mode = agent.mode || '';
  if (data.data_completeness?.missing?.length) {
    add(section, 'p', `Dữ liệu đầu vào còn thiếu · ${data.data_completeness.missing.join(', ')}`, 'agent-workbench-coverage');
  }
  const tabs = add(section, 'nav', null, 'agent-workbench-tabs');
  tabs.setAttribute('aria-label', 'Phần phân tích của Agent');
  const workspace = add(section, 'div', null, 'agent-workbench-grid');
  const main = add(workspace, 'div', null, 'agent-workbench-main');
  const inspector = add(workspace, 'aside', null, 'agent-workbench-inspector');
  add(inspector, 'h4', 'Đối chiếu bằng chứng');
  const readout = add(inspector, 'div', null, 'agent-workbench-readout');
  readout.setAttribute('aria-live', 'polite');
  let selected;

  function showSources(ids) {
    readout.replaceChildren();
    const refs = [...new Set(ids || [])].map(id => evidence.get(id)).filter(Boolean);
    if (!refs.length) {
      add(readout, 'p', 'Mục đang xem chưa có dẫn chứng nguồn trong hồ sơ.', 'agent-workbench-muted');
      return;
    }
    for (const row of refs) {
      const record = add(readout, 'details', null, 'agent-workbench-source');
      record.open = refs.length === 1;
      add(record, 'summary', row.value);
      add(record, 'p', [row.context?.source_pdf, row.context?.source_page ? `Trang ${row.context.source_page}` : null].filter(Boolean).join(' · ') || row.source_id);
      add(record, 'code', row.source_path);
      add(record, 'p', row.id, 'agent-workbench-muted');
    }
  }

  function cite(container, ids, auto = false) {
    const count = new Set((ids || []).filter(id => evidence.has(id))).size;
    if (!count) return;
    const control = add(container, 'button', `Xem ${count} bằng chứng`, 'agent-workbench-cite');
    control.type = 'button';
    control.setAttribute('aria-pressed', 'false');
    control.addEventListener('click', () => {
      selected?.setAttribute('aria-pressed', 'false');
      control.setAttribute('aria-pressed', 'true');
      selected = control;
      showSources(ids);
      if (!auto && window.matchMedia('(max-width: 950px)').matches) {
        inspector.scrollIntoView({ block: 'nearest' });
      }
    });
    return control;
  }

  function renderSummary() {
    const stats = add(main, 'dl', null, 'agent-workbench-stats');
    for (const [label, value] of [
      ['Mức ảnh hưởng', severity[assessment.impact?.severity] || 'Chưa xác định'],
      ['Bằng chứng đã đọc', readCount],
      ['Mục cần xác minh', assessment.open_questions?.length || 0],
    ]) {
      const metric = add(stats, 'div');
      add(metric, 'dt', label);
      add(metric, 'dd', value);
      if (label === 'Mức ảnh hưởng') metric.dataset.tone = { Cao: 'bad', 'Nghiêm trọng': 'bad', 'Trung bình': 'warn' }[value] || 'none';
    }
    add(main, 'h4', 'Nhận định hồ sơ');
    add(main, 'p', assessment.summary || 'Hồ sơ chưa có nhận định tổng quan.');
    if (assessment.impact?.summary) {
      const impact = add(main, 'div', null, 'agent-workbench-item');
      add(impact, 'h5', 'Ảnh hưởng cần xem xét');
      add(impact, 'p', assessment.impact.summary);
      cite(impact, assessment.impact.evidence_ids, true)?.click();
    }
    if (assessment.open_questions?.length) {
      add(main, 'h4', 'Cần xác minh trên hệ thống');
      const questions = add(main, 'ul', null, 'agent-workbench-questions');
      for (const question of assessment.open_questions) add(questions, 'li', question);
    }
  }

  function renderStages() {
    if (!stages.length && !narrative.length) add(main, 'p', 'Chưa đủ dữ liệu để dựng diễn biến.');
    for (const row of stages) {
      const item = add(main, 'article', null, 'agent-workbench-item');
      add(item, 'h4', row.stage);
      add(item, 'p', [status[row.assessment_status], ...(row.mitre || [])].filter(Boolean).join(' · '), 'agent-workbench-muted');
      add(item, 'p', row.summary);
      cite(item, row.evidence_ids);
    }
    if (narrative.length) {
      const details = add(main, 'details', null, 'agent-workbench-item');
      add(details, 'summary', 'Diễn giải theo dấu vết');
      for (const row of narrative) {
        const item = add(details, 'div', null, 'agent-workbench-narrative');
        add(item, 'p', status[row.assessment_status], 'agent-workbench-muted');
        add(item, 'p', row.text);
        cite(item, row.evidence_ids);
      }
    }
  }

  function renderPlan() {
    if (!plan.length) add(main, 'p', 'Hồ sơ chưa có đánh giá khuyến nghị.');
    for (const row of [...plan].sort((a, b) => a.priority - b.priority)) {
      const action = actions.get(row.action_id);
      const item = add(main, 'article', null, 'agent-workbench-item');
      add(item, 'p', [decisions[row.decision], row.priority ? `Ưu tiên ${row.priority}` : null].filter(Boolean).join(' · '), 'agent-workbench-muted');
      add(item, 'h4', action?.title || 'Khuyến nghị ứng cứu');
      add(item, 'p', row.rationale);
      if (review[action?.status]) add(item, 'p', review[action.status], 'agent-workbench-muted');
      cite(item, row.evidence_ids);
    }
    if (plan.length) {
      const openPlan = add(main, 'button', 'Mở kế hoạch để duyệt', 'btn btn-outline');
      openPlan.type = 'button';
      openPlan.addEventListener('click', () => goToResult('playbook'));
    }
  }

  function renderTrace() {
    add(main, 'h4', 'Nhật ký công cụ');
    add(main, 'p', `Đã đọc ${readCount} bằng chứng${Number.isInteger(agent.steps_used) ? ` · ${agent.steps_used}/${agent.max_steps} bước` : ''}`, 'agent-workbench-muted');
    if (!trace.length) add(main, 'p', 'Hồ sơ không có lượt gọi công cụ.');
    const list = add(main, 'ol', null, 'agent-workbench-questions');
    for (const step of trace) {
      const title = tools[step.tool] || (step.tool || '').replaceAll('_', ' ');
      add(list, 'li', [title, step.status, step.reason].filter(Boolean).join(' · '));
    }
    for (const warning of agent.warnings || []) add(main, 'p', warning, 'agent-workbench-warning');
    const ioc = data.agent_analysis;
    if (ioc) {
      add(main, 'h4', 'Agent phân tích chỉ báo');
      add(main, 'p', `${ioc.findings?.length || 0} chỉ báo · ${modes[ioc.mode] || 'Chưa có trạng thái'}`);
      const openEvidence = add(main, 'button', 'Mở chỉ báo và bằng chứng', 'btn btn-outline');
      openEvidence.type = 'button';
      openEvidence.addEventListener('click', () => goToResult('evidence'));
    }
  }

  const panels = [['Nhận định', renderSummary], ['Diễn biến', renderStages], ['Khuyến nghị', renderPlan], ['Nhật ký', renderTrace]];
  const controls = panels.map(([label, render]) => {
    const control = add(tabs, 'button', label);
    control.type = 'button';
    control.addEventListener('click', () => {
      for (const tab of controls) tab.setAttribute('aria-pressed', String(tab === control));
      main.replaceChildren();
      selected = null;
      readout.replaceChildren();
      add(readout, 'p', 'Chọn một mục có dẫn chứng để xem dữ kiện gốc.', 'agent-workbench-muted');
      render();
    });
    return control;
  });
  controls[0].click();
}
