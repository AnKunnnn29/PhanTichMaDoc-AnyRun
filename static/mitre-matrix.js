/* Ma trận MITRE ATT&CK: mỗi cột một tactic, mỗi ô một technique đã được ánh xạ từ hồ sơ. */
(function () {
  const TACTICS = [
    ['reconnaissance', 'Reconnaissance'], ['resource-development', 'Resource Dev.'], ['initial-access', 'Initial Access'],
    ['execution', 'Execution'], ['persistence', 'Persistence'], ['privilege-escalation', 'Privilege Esc.'],
    ['stealth', 'Stealth'], ['defense-impairment', 'Defense Impair.'], ['credential-access', 'Credential Access'],
    ['discovery', 'Discovery'], ['lateral-movement', 'Lateral Mvmt.'], ['collection', 'Collection'],
    ['command-and-control', 'C2'], ['exfiltration', 'Exfiltration'], ['impact', 'Impact'],
  ];
  const STATUS = { reported: 'Theo báo cáo', observed: 'Dữ kiện quan sát', signature: 'Chữ ký sandbox', hypothesis: 'Giả thuyết', inference: 'Suy luận' };
  const el = (parent, tag, text, cls) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    parent.append(node);
    return node;
  };

  window.renderMitreMatrix = function (root, data) {
    const mappings = data.mitre_mappings || [];
    if (!mappings.length) return;
    const techniques = new Map();
    for (const m of mappings) {
      const entry = techniques.get(m.technique_id) || { ...m, evidence: new Set(), reasons: new Set() };
      (m.evidence_ids || []).forEach(id => entry.evidence.add(id));
      if (m.reason) entry.reasons.add(m.reason);
      if (['reported', 'observed', 'signature'].includes(m.assessment_status)) entry.assessment_status = m.assessment_status;
      techniques.set(m.technique_id, entry);
    }
    const known = new Set(TACTICS.map(([key]) => key));
    const columns = [...TACTICS, ...[...new Set([...techniques.values()].flatMap(t => t.tactics || []))]
      .filter(key => !known.has(key)).map(key => [key, key])];
    const byTactic = new Map(columns.map(([key]) => [key, []]));
    for (const entry of techniques.values()) for (const tactic of entry.tactics || []) byTactic.get(tactic)?.push(entry);
    const hit = columns.filter(([key]) => byTactic.get(key).length).length;

    const box = el(root, 'section', null, 'mitre');
    const head = el(box, 'div', null, 'mitre-head');
    const title = el(head, 'div');
    el(title, 'h3', 'Ma trận MITRE ATT&CK');
    el(title, 'p', `Bản ATT&CK ${data.mitre_catalog?.version || ''}. Ô sáng là technique có bằng chứng liên kết trong hồ sơ; nét đứt là giả thuyết cần đối chiếu.`.replace('  ', ' '), 'mitre-sub');
    const figs = el(head, 'div', null, 'mitre-figs');
    const a = el(figs, 'div'); el(a, 'b', String(techniques.size)); a.append('Technique');
    const b = el(figs, 'div'); el(b, 'b', `${hit}/${columns.length}`); b.append('Tactic được chạm');

    const scroller = el(box, 'div', null, 'mitre-scroll');
    const grid = el(scroller, 'div', null, 'mitre-grid');
    grid.style.gridTemplateColumns = columns.map(([key]) => byTactic.get(key).length ? 'minmax(132px, 1fr)' : '40px').join(' ');
    const detail = el(box, 'div', null, 'mitre-detail');
    el(detail, 'p', 'Chọn một technique để xem lý do ánh xạ và số bằng chứng.', 'mitre-sub');

    columns.forEach(([key, label], index) => {
      const list = byTactic.get(key);
      const col = el(grid, 'div', null, `mitre-col${list.length ? ' is-hit' : ''}`);
      col.style.setProperty('--i', index);
      const h = el(col, 'div', null, 'mitre-col-head');
      el(h, 'span', label);
      el(h, 'b', String(list.length));
      list.sort((x, y) => x.technique_id.localeCompare(y.technique_id)).forEach(entry => {
        const solid = ['reported', 'observed', 'signature'].includes(entry.assessment_status);
        const cell = el(col, 'button', null, `mitre-cell ${solid ? 'is-solid' : 'is-hyp'}`);
        cell.type = 'button';
        el(cell, 'code', entry.technique_id);
        el(cell, 'span', entry.name);
        el(cell, 'small', `${entry.evidence.size} bằng chứng`);
        cell.addEventListener('click', () => {
          grid.querySelectorAll('.is-selected').forEach(n => n.classList.remove('is-selected'));
          grid.querySelectorAll(`[data-tid="${entry.technique_id}"]`).forEach(n => n.classList.add('is-selected'));
          detail.replaceChildren();
          const t = el(detail, 'h4', `${entry.technique_id} · ${entry.name}`);
          el(detail, 'p', `${STATUS[entry.assessment_status] || entry.assessment_status} · ${entry.evidence.size} bằng chứng · tactic: ${(entry.tactics || []).join(', ')}`, 'mitre-sub');
          entry.reasons.forEach(reason => el(detail, 'p', reason));
          if (/^https:\/\/attack\.mitre\.org\//.test(entry.url || '')) {
            const link = el(detail, 'a', 'Xem trên attack.mitre.org', 'mitre-link');
            link.href = entry.url; link.target = '_blank'; link.rel = 'noopener noreferrer';
          }
        });
        cell.dataset.tid = entry.technique_id;
      });
    });
  };
})();
