/* Kế hoạch khắc phục: thanh phân bố theo giai đoạn, nhãn giai đoạn màu, thẻ vào dần. */
(function () {
  const PHASES = [
    ['Xác minh', 'identify', 'Identification'], ['Ngăn chặn', 'contain', 'Containment'], ['Loại bỏ', 'eradicate', 'Eradication'],
    ['Phục hồi', 'recover', 'Recovery'], ['Rút kinh nghiệm', 'lessons', 'Lessons Learned'],
  ];
  const keyOf = text => PHASES.find(([vi, , en]) => text.includes(vi) || text.includes(en))?.[1] || 'other';

  function enhance(data) {
    const root = document.getElementById('playbook-content');
    if (!root) return;
    root.querySelectorAll('.response-action').forEach((card, index) => {
      card.style.setProperty('--i', index);
      const meta = card.querySelectorAll('.response-meta > span');
      const phase = meta[1];
      if (phase) { phase.classList.add('pb-phase'); phase.dataset.phase = keyOf(phase.textContent); card.dataset.phase = phase.dataset.phase; }
      const priority = card.querySelector('.response-priority');
      card.dataset.priority = priority ? priority.textContent.replace(/\D/g, '') : '';
    });

    root.querySelectorAll('.response-scope p, .agent-rationale').forEach(node => {
      if (node.dataset.chips || node.children.length) return;
      node.dataset.chips = '1';
      const parts = node.textContent.split(/\b([0-9a-fA-F]{32,64})\b/);
      if (parts.length < 2) return;
      node.replaceChildren(...parts.map((part, i) => {
        if (i % 2 === 0) return document.createTextNode(part);
        const code = document.createElement('code');
        code.className = 'pb-hash';
        code.textContent = part;
        return code;
      }));
    });

    root.querySelector('.pb-bar')?.remove();
    const actions = data.playbook?.actions || [];
    if (!actions.length) return;
    const holder = root.querySelector('.response-overview > div');
    if (!holder) return;
    const bar = document.createElement('div');
    bar.className = 'pb-bar';
    const track = document.createElement('div');
    track.className = 'pb-track';
    const legend = document.createElement('ul');
    legend.className = 'pb-legend';
    for (const [label, key, en] of PHASES) {
      const count = actions.filter(a => (a.phase || '').includes(en)).length;
      if (!count) continue;
      const seg = document.createElement('i');
      seg.dataset.phase = key;
      seg.style.flexGrow = String(count);
      seg.title = `${label}: ${count}`;
      track.append(seg);
      const item = document.createElement('li');
      item.dataset.phase = key;
      item.textContent = `${label} ${count}`;
      legend.append(item);
    }
    bar.append(track, legend);
    holder.append(bar);
  }

  const original = window.renderResponsePlan;
  if (typeof original === 'function') {
    window.renderResponsePlan = function (data) {
      const result = original.apply(this, arguments);
      try { enhance(data); } catch (error) { console.warn('playbook-ui', error); }
      return result;
    };
  }
})();
