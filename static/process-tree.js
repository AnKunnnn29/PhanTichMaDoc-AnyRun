/* Cây tiến trình có phát lại theo thời gian + hiệu ứng số đếm / đồng hồ.
   Chỉ dùng dữ liệu thật trong evidence_bundle (uuid, parentUuid, startTime, cmd, threatLevel). */
(function () {
  const reduceMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const el = (parent, tag, text, cls) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    parent.append(node);
    return node;
  };
  const fmt = ms => `+${(ms / 1000).toFixed(1)}s`;

  function buildRows(data) {
    const evidence = (data.evidence_bundle?.evidence || []).filter(row => row.type === 'process' && row.context?.uuid);
    const byId = new Map(evidence.map(row => [row.context.uuid, row]));
    const times = evidence.map(row => row.context.startTime).filter(Number.isFinite);
    const t0 = times.length ? Math.min(...times) : 0;
    const timed = times.length === evidence.length && evidence.length > 0;
    const children = new Map();
    const roots = [];
    for (const row of evidence) {
      const parent = row.context.parentUuid;
      if (byId.has(parent) && parent !== row.context.uuid) {
        if (!children.has(parent)) children.set(parent, []);
        children.get(parent).push(row);
      } else roots.push(row);
    }
    const order = (a, b) => (a.context.startTime || 0) - (b.context.startTime || 0);
    const rows = [];
    const walk = (row, depth) => {
      rows.push({ row, depth, offset: timed ? row.context.startTime - t0 : 0 });
      for (const child of (children.get(row.context.uuid) || []).sort(order)) walk(child, depth + 1);
    };
    roots.sort(order).forEach(row => walk(row, 0));
    return { rows, timed, span: timed ? Math.max(1000, ...rows.map(item => item.offset)) : 0 };
  }

  const level = row => row.context.scores?.verdict?.threatLevel || 0;

  window.renderProcessTree = function (root, data) {
    const { rows, timed, span } = buildRows(data);
    if (rows.length < 2) return;
    const box = el(root, 'section', null, 'ptree');
    const head = el(box, 'div', null, 'ptree-head');
    const title = el(head, 'div');
    el(title, 'h3', 'Cây tiến trình');
    el(title, 'p', timed ? 'Phát lại theo mốc thời gian của báo cáo sandbox. Bấm một tiến trình để xem lệnh đã chạy.'
      : 'Báo cáo không có mốc thời gian; hiển thị theo quan hệ cha – con.', 'ptree-sub');
    const live = el(head, 'div', null, 'ptree-live');
    const liveSpawn = el(el(live, 'div'), 'b', '0');
    liveSpawn.parentElement.append('Tiến trình');
    const liveFlag = el(el(live, 'div', null, 'is-bad'), 'b', '0');
    liveFlag.parentElement.append('Bị gắn cờ');

    const body = el(box, 'div', null, 'ptree-body');
    const list = el(body, 'ol', null, 'ptree-list');
    const detail = el(body, 'aside', null, 'ptree-detail');
    el(detail, 'p', 'Chọn một tiến trình để xem chi tiết.', 'ptree-empty');

    const items = rows.map(({ row, depth, offset }) => {
      const li = el(list, 'li', null, `ptree-row lv${Math.min(2, level(row))}`);
      li.style.setProperty('--depth', depth);
      li.tabIndex = 0;
      li.setAttribute('role', 'button');
      el(li, 'span', null, 'ptree-dot');
      el(li, 'span', row.context.name || row.value, 'ptree-name');
      el(li, 'span', row.context.pid != null ? `PID ${row.context.pid}` : '', 'ptree-pid');
      if (level(row) >= 1) el(li, 'span', level(row) >= 2 ? 'Độc hại' : 'Đáng ngờ', 'ptree-flag');
      if (timed) el(li, 'span', fmt(offset), 'ptree-time');
      const show = () => {
        list.querySelectorAll('.is-selected').forEach(node => node.classList.remove('is-selected'));
        li.classList.add('is-selected');
        detail.replaceChildren();
        const c = row.context;
        el(detail, 'h4', c.name || row.value);
        el(detail, 'p', [c.description, c.company].filter(Boolean).join(' · '), 'ptree-sub');
        if (c.cmd) el(detail, 'code', c.cmd, 'ptree-cmd');
        const facts = el(detail, 'dl', null, 'ptree-facts');
        for (const [k, v] of [['Tiến trình cha', c.parentName], ['Đường dẫn', c.path], ['Người dùng', c.user],
          ['Mức toàn vẹn', c.integrity], ['Bắt đầu', timed ? fmt(offset) : null]]) {
          if (!v) continue;
          const wrap = el(facts, 'div');
          el(wrap, 'dt', k);
          el(wrap, 'dd', v);
        }
        if (c.indicators?.length) {
          const tags = el(detail, 'div', null, 'ptree-tags');
          c.indicators.forEach(tag => el(tags, 'span', tag));
        }
        if (row.source_path) el(detail, 'p', `Nguồn: ${row.source_id || 'report'} ${row.source_path}`, 'ptree-sub');
      };
      li.addEventListener('click', show);
      li.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); show(); } });
      return { li, offset, flagged: level(row) >= 1 };
    });

    function apply(now, animate) {
      let spawned = 0, flagged = 0;
      for (const item of items) {
        const on = item.offset <= now;
        if (on && !item.li.classList.contains('is-on') && animate) {
          item.li.classList.add('is-new');
          item.pending = true;
          setTimeout(() => item.li.classList.remove('is-new'), 900);
        }
        item.li.classList.toggle('is-on', on);
        if (item.pending) { item.pending = false; list.scrollTop = Math.max(0, item.li.offsetTop - list.clientHeight + 48); }
        if (on) { spawned++; if (item.flagged) flagged++; }
      }
      liveSpawn.textContent = spawned;
      liveFlag.textContent = flagged;
      return spawned;
    }

    if (!timed) { items.forEach(item => item.li.classList.add('is-on')); apply(Infinity, false); return; }

    const bar = el(box, 'div', null, 'ptree-controls');
    const play = el(bar, 'button', '▶', 'btn btn-outline ptree-play');
    play.type = 'button';
    play.setAttribute('aria-label', 'Phát lại');
    const slider = el(bar, 'input');
    Object.assign(slider, { type: 'range', min: 0, max: span, step: 50, value: span });
    slider.setAttribute('aria-label', 'Mốc thời gian');
    const clock = el(bar, 'span', fmt(span), 'ptree-clock');
    const marks = el(box, 'div', null, 'ptree-marks');
    marks.setAttribute('aria-hidden', 'true');
    items.filter(item => item.flagged).forEach(item => {
      const mark = el(marks, 'i');
      mark.style.left = `${(item.offset / span) * 100}%`;
    });

    let now = span, raf = 0, last = 0;
    const set = (value, animate) => { now = value; slider.value = value; clock.textContent = fmt(value); list.dataset.now = value; apply(value, animate); };
    const stop = () => { cancelAnimationFrame(raf); raf = 0; play.textContent = '▶'; };
    const tick = stamp => {
      const dt = stamp - last; last = stamp;
      set(Math.min(span, now + dt * span / 12000), true);
      if (now >= span) stop(); else raf = requestAnimationFrame(tick);
    };
    const start = () => {
      if (now >= span) set(0, false);
      play.textContent = '❚❚';
      last = performance.now();
      raf = requestAnimationFrame(tick);
    };
    play.addEventListener('click', () => (raf ? stop() : start()));
    slider.addEventListener('input', () => { stop(); set(Number(slider.value), false); });
    set(span, false);
    if (!reduceMotion() && 'IntersectionObserver' in window) {
      const seen = new IntersectionObserver(entries => {
        if (entries.some(entry => entry.isIntersecting)) { seen.disconnect(); set(0, false); start(); }
      }, { threshold: 0.35 });
      seen.observe(box);
    }
  };

  /* Số đếm tăng dần cho các số liệu nguyên khi chúng xuất hiện. */
  const COUNT = '.verdict-figures b, .overview-stat b, .ioc-summary b, .plan-figures dd, .exp-stats b';
  function countUp(node) {
    if (node.dataset.counted || !/^\d{1,6}$/.test(node.textContent.trim())) return;
    node.dataset.counted = '1';
    const target = Number(node.textContent);
    if (reduceMotion() || target < 2) return;
    const begin = performance.now(), length = 900;
    const step = stamp => {
      const p = Math.min(1, (stamp - begin) / length);
      node.textContent = Math.round(target * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(step);
    };
    node.textContent = '0';
    requestAnimationFrame(step);
  }
  const scan = scope => scope.querySelectorAll?.(COUNT).forEach(countUp);
  new MutationObserver(records => {
    for (const record of records) record.addedNodes.forEach(node => {
      if (node.nodeType !== 1) return;
      if (node.matches(COUNT)) countUp(node); else scan(node);
    });
  }).observe(document.documentElement, { childList: true, subtree: true });

  /* Đồng hồ rủi ro: kim chạy từ 0 tới điểm thật. */
  window.riskGauge = function (parent, score) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 120 70');
    svg.setAttribute('class', 'risk-gauge');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', `Điểm rủi ro ${score} trên 100`);
    const arc = 'M 10 62 A 50 50 0 0 1 110 62';
    const path = (cls) => { const p = document.createElementNS(ns, 'path'); p.setAttribute('d', arc); p.setAttribute('class', cls); p.setAttribute('pathLength', '100'); svg.append(p); return p; };
    path('gauge-track');
    const fill = path('gauge-fill');
    const needle = document.createElementNS(ns, 'line');
    Object.assign(needle.style, { transformOrigin: '60px 62px' });
    needle.setAttribute('x1', '60'); needle.setAttribute('y1', '62'); needle.setAttribute('x2', '60'); needle.setAttribute('y2', '18');
    needle.setAttribute('class', 'gauge-needle');
    svg.append(needle);
    const hub = document.createElementNS(ns, 'circle');
    hub.setAttribute('cx', '60'); hub.setAttribute('cy', '62'); hub.setAttribute('r', '4'); hub.setAttribute('class', 'gauge-hub');
    svg.append(hub);
    const value = Math.max(0, Math.min(100, score));
    svg.dataset.tone = value >= 60 ? 'bad' : value >= 25 ? 'warn' : 'ok';
    fill.style.strokeDasharray = '100';
    fill.style.strokeDashoffset = '100';
    needle.style.transform = 'rotate(-90deg)';
    parent.append(svg);
    setTimeout(() => {
      void svg.getBoundingClientRect();
      fill.style.strokeDashoffset = String(100 - value);
      needle.style.transform = `rotate(${-90 + value * 1.8}deg)`;
    }, 80);
  };
})();
