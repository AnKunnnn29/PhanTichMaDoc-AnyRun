/* Trang Bằng chứng nguồn: dải số liệu, thanh mục lục cuộn theo, nhãn mức độ, mở/đóng có chuyển động. */
(function () {
  const el = (parent, tag, text, cls) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    parent.append(node);
    return node;
  };
  const SEV = { 'Nghiêm trọng': 'critical', 'Cao': 'high', 'Trung bình': 'medium', 'Thấp': 'low', 'Thông tin': 'info' };
  let spy = null;

  function enhance(data) {
    const root = document.getElementById('evidence-content');
    if (!root) return;
    root.querySelectorAll('.ev-top, .ev-nav').forEach(node => node.remove());
    spy?.disconnect();
    const sections = [...root.querySelectorAll(':scope > section')];
    if (!sections.length) return;

    const story = data.process_story;
    const narrative = data.case_agent?.assessment?.attack_narrative || [];
    const tiles = [
      [(data.evidence_bundle?.evidence || []).length, 'Dòng bằng chứng nguồn'],
      [story?.processes?.length, 'Tiến trình'],
      [story?.drop_execute?.length, 'Tệp thả khớp tiến trình'],
      [data.impact_analysis?.categories?.length, 'Nhóm tác động'],
      [narrative.length || null, 'Nhận định diễn biến'],
    ].filter(([value]) => Number.isFinite(value));

    const top = document.createElement('div');
    top.className = 'ev-top';
    root.prepend(top);
    if (tiles.length) {
      const strip = el(top, 'div', null, 'ev-stats');
      tiles.forEach(([value, label]) => {
        const tile = el(strip, 'div');
        el(tile, 'b', String(value));
        tile.append(label);
      });
    }
    const nav = document.createElement('nav');
    nav.className = 'ev-nav';
    top.after(nav);
    nav.setAttribute('aria-label', 'Mục trong trang');
    const chips = new Map();
    sections.forEach((section, index) => {
      const title = section.querySelector(':scope > h3')?.textContent?.trim();
      if (!title) return;
      section.id = section.id || `ev-section-${index}`;
      section.classList.add('ev-section');
      const chip = el(nav, 'button', title, 'ev-chip');
      chip.type = 'button';
      chip.addEventListener('click', () => {
        section.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
        const first = section.querySelector('details');
        if (first && !first.open) first.open = true;
      });
      chips.set(section, chip);
    });

    root.querySelectorAll('.action-card > summary').forEach(summary => {
      const level = SEV[summary.textContent.split('·').pop().trim()];
      if (!level) return;
      summary.parentElement.dataset.sev = level;
      const text = summary.textContent;
      const cut = text.lastIndexOf('·');
      summary.textContent = text.slice(0, cut).trim();
      el(summary, 'span', text.slice(cut + 1).trim(), `ev-badge is-${level}`);
    });

    if ('IntersectionObserver' in window) {
      spy = new IntersectionObserver(entries => {
        for (const entry of entries) if (entry.isIntersecting) {
          chips.forEach(chip => chip.classList.remove('is-active'));
          chips.get(entry.target)?.classList.add('is-active');
        }
      }, { rootMargin: '-120px 0px -60% 0px' });
      chips.forEach((_, section) => spy.observe(section));
    }
  }

  const original = window.renderEvidencePanel;
  if (typeof original === 'function') {
    window.renderEvidencePanel = function (data) {
      const result = original.apply(this, arguments);
      try { enhance(data); } catch (error) { console.warn('evidence-ui', error); }
      return result;
    };
  }
})();
