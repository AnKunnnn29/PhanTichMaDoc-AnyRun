/* Mô phỏng hoạt động của mã độc trên máy bị nhiễm.
   Chỉ dựng từ dữ liệu thật trong hồ sơ: giờ bắt đầu và dòng lệnh của tiến trình, tệp và kết nối gắn với tiến trình.
   Báo cáo sandbox không ghi giờ từng tệp hay kết nối; các sự kiện đó được đặt tại thời điểm tiến trình sinh ra chúng. */
(function () {
  const CATS = [
    { id: 'exec', label: 'Thực thi', tone: 'info' },
    { id: 'drop', label: 'Thả tệp', tone: 'warn' },
    { id: 'persist', label: 'Tự khởi động', tone: 'warn' },
    { id: 'evade', label: 'Né tránh phòng thủ', tone: 'bad' },
    { id: 'encrypt', label: 'Mã hóa & phá hủy', tone: 'bad' },
    { id: 'net', label: 'Mạng', tone: 'info' },
  ];
  const INFO = {
    exec: ['Mẫu chạy và sinh ra các tiến trình con (powershell, cmd, cscript…) để thực thi lệnh.', 'T1059'],
    drop: ['Mẫu thả thêm tệp thực thi vào máy để dùng ở các bước sau.', 'T1105'],
    persist: ['Mẫu tạo tác vụ lập lịch và chép tệp vào thư mục Startup để sống sót sau khi khởi động lại.', 'T1053.005 · T1547.001'],
    evade: ['Mẫu tắt/né Windows Defender (loại trừ đường dẫn) và ẩn tệp để khỏi bị phát hiện.', 'T1562.001 · T1564.001'],
    encrypt: ['Mẫu mã hóa tệp của nạn nhân và để lại thông báo đòi tiền chuộc.', 'T1486'],
    net: ['Tiến trình mở kết nối ra ngoài; cần xem đích có độc hại hay chỉ là hạ tầng hợp lệ.', 'T1071'],
  };
  const catOf = id => CATS.find(c => c.id === id);
  const reduceMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const el = (parent, tag, text, cls) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    parent.append(node);
    return node;
  };
  const fmt = ms => `+${(ms / 1000).toFixed(1)}s`;
  const nm = name => { const t = String(name || 'tiến trình'); return t.length > 26 ? `${t.slice(0, 8)}…${t.slice(-8)}` : t; };
  const short = (text, n = 120) => (String(text || '').length > n ? String(text).slice(0, n - 1) + '…' : String(text || ''));

  const USER_EXT = new Set('doc docx xls xlsx ppt pptx pdf rtf txt csv odt jpg jpeg png gif bmp mp3 mp4 avi mov zip rar 7z sql db mdb pst ost psd dwg xml html py java cpp c cs php js json key pem pfx vsd'.split(' '));
  const EXEC_EXT = new Set('exe dll scr sys bat cmd ps1 vbs js jse hta msi lnk com pif'.split(' '));
  const TEMP_EXT = new Set(['tmp', 'temp', 'wncryt']);
  const RE = {
    persist: /schtasks[^|]*\/create|reg(\.exe)?\s+add[^|]*\\run\b/i,
    evade: /add-mppreference|set-mppreference|exclusionpath|disablerealtime|attrib\s+\+h|icacls[^|]*everyone|takeown|netsh\s+advfirewall|wevtutil\s+cl/i,
    destroy: /vssadmin[^|]*delete|wmic[^|]*shadowcopy|bcdedit|cipher\s+\/w|wbadmin[^|]*delete/i,
    script: /powershell|pwsh|cmd(\.exe)?\s+\/c|cscript|wscript|mshta|rundll32|regsvr32|\.vbs|\.js\b|\.bat\b|wmic/i,
    note: /(read_?me|decrypt|how_to|restore|recover|ransom|@please|instructions?).*\.(txt|html?|hta|bmp|png|url)$/i,
    startup: /\\start menu\\programs\\startup\\/i,
  };

  function classifyProcess(ctx, isFirst) {
    const cmd = `${ctx.cmd || ''} ${ctx.path || ''}`;
    if (RE.destroy.test(cmd)) return 'encrypt';
    if (RE.evade.test(cmd)) return 'evade';
    if (RE.persist.test(cmd)) return 'persist';
    const level = ctx.scores?.verdict?.threatLevel || 0;
    if (isFirst || level > 0 || RE.script.test(cmd) || (ctx.indicators || []).length) return 'exec';
    return null;
  }

  function build(data) {
    const evidence = data.evidence_bundle?.evidence || [];
    const procs = evidence.filter(row => row.type === 'process' && Number.isFinite(row.context?.startTime));
    if (procs.length < 3) return null;
    procs.sort((a, b) => a.context.startTime - b.context.startTime);
    const t0 = procs[0].context.startTime;
    const byPid = new Map();
    procs.forEach(row => { if (!byPid.has(row.context.pid)) byPid.set(row.context.pid, row); });
    const events = [];
    const procTimes = [];
    procs.forEach((row, index) => {
      const ctx = row.context;
      const t = ctx.startTime - t0;
      procTimes.push(t);
      const cat = classifyProcess(ctx, index === 0);
      if (!cat) return;
      events.push({
        t, cat, exact: true, count: 1, kind: 'proc',
        title: nm(ctx.name),
        text: short(ctx.cmd || ctx.path, 130),
        detail: [
          ['Tiến trình', `${ctx.name} (PID ${ctx.pid}) do ${ctx.parentName || 'không rõ'} tạo`],
          ['Dòng lệnh', ctx.cmd || ctx.path || ''],
          ['Quyền / người dùng', `${ctx.integrity || '?'} · ${ctx.user || '?'}`],
          ['Dấu hiệu', (ctx.indicators || []).join(', ') || 'không có'],
          ['Thời điểm', 'chính xác theo giờ bắt đầu tiến trình'],
        ],
        ids: [row.id],
      });
    });

    // Tệp: gom theo (tiến trình, loại)
    const fileGroups = new Map();
    let unplaced = 0;
    evidence.filter(row => row.type === 'file' && row.value).forEach(row => {
      const path = String(row.value || '');
      // Cùng quy tắc với bộ phân tích tác động của hệ thống (impact_analysis.py) để số liệu khớp báo cáo.
      const name = path.split('\\').pop();
      const dot = name.lastIndexOf('.');
      const ext = dot > 0 ? name.slice(dot + 1).toLowerCase() : '';
      const rest = dot > 0 ? name.slice(0, dot) : '';
      const dot2 = rest.lastIndexOf('.');
      const inner = dot2 > 0 ? rest.slice(dot2 + 1).toLowerCase() : '';
      const kinds = [];
      if (inner && USER_EXT.has(inner) && ext && !USER_EXT.has(ext) && !EXEC_EXT.has(ext) && !TEMP_EXT.has(ext)) kinds.push(['encrypt', false]);
      if (RE.note.test(name)) kinds.push(['encrypt', true]);
      if (RE.startup.test(path) && (EXEC_EXT.has(ext) || ext === 'wnry')) kinds.push(['persist', false]);
      if (EXEC_EXT.has(ext) && !/^__PSScriptPolicyTest_/i.test(name)) kinds.push(['drop', false]);
      if (!kinds.length) return;
      const owner = byPid.get(row.context.pid);
      if (!owner) { unplaced += 1; return; }
      for (const [cat, note] of kinds) {
        const key = `${owner.context.pid}|${cat}|${note}`;
        if (!fileGroups.has(key)) fileGroups.set(key, { owner, cat, note, rows: [] });
        fileGroups.get(key).rows.push(row);
      }
    });
    for (const group of fileGroups.values()) {
      const ctx = group.owner.context;
      const sample = group.rows.slice(0, 3).map(r => String(r.value).split('\\').pop());
      const verb = group.note ? 'để lại ghi chú đòi tiền' : { encrypt: 'mã hóa', persist: 'ghi vào thư mục khởi động', drop: 'thả' }[group.cat];
      events.push({
        t: ctx.startTime - t0, cat: group.cat, exact: false, count: group.rows.length, kind: 'file', note: !!group.note,
        title: `${nm(ctx.name)} ${verb} ${group.rows.length} tệp`,
        text: sample.join(', ') + (group.rows.length > 3 ? ' …' : ''),
        detail: [
          ['Tiến trình', `${ctx.name} (PID ${ctx.pid})`],
          ['Số tệp', String(group.rows.length)],
          ['Ví dụ', group.rows.slice(0, 4).map(r => r.value).join('\n')],
          ['Thời điểm', 'gần đúng: báo cáo không ghi giờ từng tệp, nên đặt tại lúc tiến trình bắt đầu'],
        ],
        ids: group.rows.slice(0, 12).map(r => r.id),
      });
    }

    // Mạng: gom theo tiến trình
    const netGroups = new Map();
    const lastT = procTimes[procTimes.length - 1];
    const seenDest = new Set();
    evidence.filter(row => row.type === 'ip' && row.context?.port).forEach(row => {
      const dest = row.context.ip || row.value;
      if (seenDest.has(dest)) return; // mỗi đích IP chỉ tính một lần
      seenDest.add(dest);
      const ctx = row.context;
      let owner = byPid.get(ctx.pid);
      let key = ctx.pid;
      if (!owner) {
        // Tiến trình không có trong cây của báo cáo (ví dụ svchost, SIHClient): không biết giờ, đặt ở cuối.
        key = `x|${ctx.process || ''}|${ctx.pid || ''}`;
        owner = { context: { name: ctx.process || 'tiến trình ngoài cây', pid: ctx.pid || '?', startTime: t0 + lastT, outside: true } };
      }
      if (!netGroups.has(key)) netGroups.set(key, { owner, rows: [] });
      netGroups.get(key).rows.push(row);
    });
    for (const group of netGroups.values()) {
      const ctx = group.owner.context;
      const dests = new Set(group.rows.map(r => r.context.ip || r.value));
      const rep = group.rows.map(r => String(r.context.reputation || '').toLowerCase());
      const bad = rep.filter(r => /malicious/.test(r)).length;
      const warn = rep.filter(r => /suspicious/.test(r)).length;
      const clean = rep.every(r => /whitelist|trusted|clean/.test(r));
      events.push({
        t: ctx.startTime - t0, cat: 'net', exact: false, count: dests.size, kind: 'net',
        tone: bad ? 'bad' : warn ? 'warn' : 'info',
        title: `${nm(ctx.name)} kết nối ${dests.size} đích`,
        text: clean ? 'toàn bộ được nguồn đánh giá là hạ tầng hợp lệ' : `${bad} độc hại, ${warn} đáng ngờ`,
        detail: [
          ['Tiến trình', `${ctx.name} (PID ${ctx.pid})`],
          ['Số đích / kết nối', `${dests.size} / ${group.rows.length}`],
          ['Ví dụ', [...dests].slice(0, 5).join(', ')],
          ['Đánh giá nguồn', clean ? 'whitelisted (Microsoft, CDN…)' : `${bad} độc hại, ${warn} đáng ngờ`],
          ['Thời điểm', ctx.outside ? 'không xác định: tiến trình này không có trong cây tiến trình của báo cáo nên được đặt ở cuối phiên' : 'gần đúng: đặt tại lúc tiến trình bắt đầu'],
        ],
        ids: group.rows.slice(0, 12).map(r => r.id),
      });
    }
    events.sort((a, b) => a.t - b.t || CATS.findIndex(c => c.id === a.cat) - CATS.findIndex(c => c.id === b.cat));
    events.forEach((ev, i) => { ev.i = i; });
    const span = Math.max(1000, procTimes[procTimes.length - 1]);
    return { events, procTimes, span, total: procs.length, unplaced };
  }

  window.renderAttackSim = function (root, data) {
    const sim = build(data);
    if (!sim || sim.events.length < 3) return;
    const { events, procTimes, span } = sim;
    const reduced = reduceMotion();

    const box = el(root, 'section', null, 'asim');
    const head = el(box, 'div', null, 'asim-head');
    const title = el(head, 'div');
    el(title, 'h3', 'Mô phỏng hoạt động của mã độc');
    el(title, 'p', 'Phát lại những gì mẫu làm trên máy theo thứ tự thời gian của sandbox.', 'asim-sub');
    const controls = el(head, 'div', null, 'asim-controls');
    const playBtn = el(controls, 'button', '▶ Phát', 'asim-btn asim-play');
    playBtn.type = 'button';
    const speedBtn = el(controls, 'button', '1×', 'asim-btn');
    speedBtn.type = 'button';
    speedBtn.title = 'Tốc độ phát';
    const resetBtn = el(controls, 'button', '↺', 'asim-btn');
    resetBtn.type = 'button';
    resetBtn.title = 'Phát lại từ đầu';

    // Chuỗi giai đoạn
    const stages = el(box, 'ol', null, 'asim-stages');
    const stageNodes = {};
    CATS.forEach(cat => {
      const li = el(stages, 'li', null, 'asim-stage');
      li.dataset.tone = cat.tone;
      el(li, 'span', cat.label);
      stageNodes[cat.id] = li;
    });

    const body = el(box, 'div', null, 'asim-body');
    // Máy bị nhiễm: bộ đếm sống
    const host = el(body, 'div', null, 'asim-host');
    el(host, 'div', 'Máy bị nhiễm', 'asim-host-title');
    const meters = {};
    [['proc', 'Tiến trình đã chạy', 'info'], ['drop', 'Tệp thực thi được thả', 'warn'], ['persist', 'Tác vụ lập lịch + tệp Startup', 'warn'],
      ['evade', 'Thao tác né tránh', 'bad'], ['encrypt', 'Tệp bị mã hóa / hủy', 'bad'], ['net', 'Đích IP có kết nối', 'info']].forEach(([id, label, tone]) => {
      const tile = el(host, 'div', null, 'asim-meter');
      tile.dataset.tone = tone;
      const value = el(tile, 'b', '0');
      el(tile, 'span', label);
      tile.tabIndex = 0; tile.style.cursor = 'pointer'; tile.title = 'Bấm để xem danh sách';
      tile.addEventListener('click', () => showCategory(id));
      tile.addEventListener('keydown', e => { if (e.key === 'Enter') showCategory(id); });
      meters[id] = { tile, value, shown: 0 };
    });

    // Nhật ký sự kiện
    const logWrap = el(body, 'div', null, 'asim-log-wrap');
    el(logWrap, 'div', 'Nhật ký sự kiện', 'asim-host-title');
    const log = el(logWrap, 'ol', null, 'asim-log');
    const now = el(box, 'div', null, 'asim-now');

    // Dòng thời gian theo làn
    const lanes = el(box, 'div', null, 'asim-lanes');
    const laneBody = el(lanes, 'div', null, 'asim-lane-body');
    const laneNodes = {};
    CATS.forEach(cat => {
      const row = el(laneBody, 'div', null, 'asim-lane');
      el(row, 'span', cat.label, 'asim-lane-label');
      laneNodes[cat.id] = el(row, 'div', null, 'asim-lane-track');
      laneNodes[cat.id].dataset.tone = cat.tone;
    });
    const area = el(laneBody, 'div', null, 'asim-area');
    const playhead = el(area, 'div', null, 'asim-playhead');
    const dots = events.map(ev => {
      const dot = el(laneNodes[ev.cat], 'button', null, 'asim-dot');
      dot.type = 'button';
      dot.style.left = `${(ev.t / span) * 100}%`;
      const size = ev.count > 1 ? Math.min(20, 9 + Math.log2(ev.count) * 2) : 9;
      dot.style.width = dot.style.height = `${size}px`;
      dot.dataset.tone = ev.tone || catOf(ev.cat).tone;
      dot.dataset.exact = ev.exact ? '1' : '0';
      dot.title = `${fmt(ev.t)} · ${ev.title}`;
      dot.setAttribute('aria-label', `${fmt(ev.t)} ${ev.title}`);
      dot.addEventListener('click', () => { select(ev); });
      return dot;
    });
    const axis = el(lanes, 'div', null, 'asim-axis');
    el(axis, 'span', '0s');
    el(axis, 'span', `${(span / 2000).toFixed(0)}s`);
    el(axis, 'span', `${(span / 1000).toFixed(0)}s`);
    const scrub = el(box, 'input', null, 'asim-scrub');
    scrub.type = 'range'; scrub.min = '0'; scrub.max = String(span); scrub.value = '0'; scrub.step = '50';
    scrub.setAttribute('aria-label', 'Kéo để xem trạng thái tại một thời điểm');
    const clock = el(box, 'p', null, 'asim-clock');
    const legend = el(box, 'p', null, 'asim-legend');
    legend.innerHTML = '<i class="solid"></i> giờ chính xác của tiến trình <i class="ring"></i> gần đúng (đặt tại lúc tiến trình sinh ra tệp/kết nối) · vòng to = nhiều tệp';
    const detail = el(box, 'aside', null, 'asim-detail');
    el(detail, 'p', 'Bấm một dòng nhật ký, một chấm trên dòng thời gian hoặc một ô số liệu để xem chi tiết.', 'asim-empty');
    const note = el(box, 'p', `Dựng từ ${sim.total} tiến trình có giờ bắt đầu trong báo cáo. Điểm đặc là giờ chính xác của tiến trình; điểm rỗng (tệp, mạng) được đặt tại lúc tiến trình sinh ra chúng vì báo cáo không ghi giờ từng sự kiện. Đây là mô phỏng trình bày lại dữ liệu sandbox, không phải chạy lại mẫu.`, 'asim-note');

    // Trạng thái phát
    let cursor = 0, playing = false, timer = null, speed = 1, lastShown = -1, selected = null;
    const realMs = Math.max(9000, Math.min(22000, span * 0.45));
    const speeds = [1, 2, 4];

    function addLogLine(ev, animate) {
      const li = el(log, 'li', null, 'asim-line');
      li.dataset.tone = ev.tone || catOf(ev.cat).tone;
      li.dataset.i = String(ev.i);
      el(li, 'time', fmt(ev.t));
      el(li, 'em', catOf(ev.cat).label);
      const main = el(li, 'span');
      el(main, 'strong', ev.title);
      el(main, 'small', ev.text);
      li.tabIndex = 0;
      li.addEventListener('click', () => select(ev));
      li.addEventListener('keydown', e => { if (e.key === 'Enter') select(ev); });
      if (animate && !reduced) li.classList.add('asim-in');
      return li;
    }
    function select(ev) {
      selected = ev;
      detail.replaceChildren();
      const head2 = el(detail, 'div', null, 'asim-detail-head');
      head2.dataset.tone = ev.tone || catOf(ev.cat).tone;
      el(head2, 'span', catOf(ev.cat).label);
      el(head2, 'b', ev.title);
      const dl = el(detail, 'dl');
      for (const [k, v] of ev.detail) {
        el(dl, 'dt', k);
        el(dl, 'dd', v);
      }
      log.querySelectorAll('.asim-line').forEach(line => line.classList.toggle('is-selected', line.dataset.i === String(ev.i)));
      dots.forEach((dot, i) => dot.classList.toggle('is-selected', i === ev.i));
      detail.scrollIntoView({ block: 'nearest', behavior: reduced ? 'auto' : 'smooth' });
    }
    function showCategory(id) {
      const info = INFO[id] || ['', ''];
      const label = { proc: 'Tiến trình đã chạy', drop: 'Tệp thực thi được thả', persist: 'Điểm tự khởi động', evade: 'Thao tác né tránh', encrypt: 'Tệp bị mã hóa / hủy', net: 'Đích IP có kết nối' }[id];
      const list = id === 'proc' ? events.filter(e => e.kind === 'proc') : events.filter(e => e.cat === id);
      const cat = id === 'proc' ? 'exec' : id;
      detail.replaceChildren();
      const h = el(detail, 'div', null, 'asim-detail-head');
      h.dataset.tone = catOf(cat).tone;
      el(h, 'span', 'Danh sách');
      el(h, 'b', `${label}: ${list.length} nhóm sự kiện tính đến ${fmt(cursor)}`);
      const dl = el(detail, 'dl');
      for (const e of list.filter(e => e.t <= cursor).slice(0, 14)) { el(dl, 'dt', fmt(e.t)); el(dl, 'dd', `${e.title} — ${e.text}`); }
      if (!list.some(e => e.t <= cursor)) el(detail, 'p', 'Chưa có sự kiện nào tại thời điểm này.', 'asim-empty');
      el(detail, 'p', `${info[0]} ${info[1] ? 'ATT&CK: ' + info[1] : ''}`, 'asim-empty');
      detail.scrollIntoView({ block: 'nearest', behavior: reduced ? 'auto' : 'smooth' });
    }
    function counts(t) {
      const c = { proc: procTimes.filter(x => x <= t).length, drop: 0, persist: 0, evade: 0, encrypt: 0, net: 0 };
      for (const ev of events) {
        if (ev.t > t) break;
        if (ev.cat === 'drop') c.drop += ev.count;
        else if (ev.cat === 'persist') c.persist += ev.kind === 'proc' ? 1 : ev.count;
        else if (ev.cat === 'evade') c.evade += 1;
        else if (ev.cat === 'encrypt') c.encrypt += ev.kind === 'proc' ? 1 : ev.note ? 0 : ev.count;
        else if (ev.cat === 'net') c.net += ev.count;
      }
      return c;
    }
    function tween(meter, target) {
      if (reduced || target <= meter.shown) { meter.shown = target; meter.value.textContent = target; return; }
      const from = meter.shown; const start = performance.now(); meter.shown = target;
      const step = () => {
        const k = Math.min(1, (performance.now() - start) / 500);
        meter.value.textContent = Math.round(from + (target - from) * k);
        if (k < 1) setTimeout(step, 30);
      };
      step();
    }
    function render(t, forward) {
      cursor = t;
      scrub.value = String(Math.round(t));
      playhead.style.left = `${(t / span) * 100}%`;
      clock.textContent = `Thời điểm mô phỏng ${fmt(t)} / ${fmt(span)}`;
      let upto = -1;
      for (const ev of events) { if (ev.t <= t) upto = ev.i; else break; }
      if (!forward || upto < lastShown) {
        log.replaceChildren();
        for (let i = 0; i <= upto; i++) addLogLine(events[i], false);
        lastShown = upto;
      } else {
        for (let i = lastShown + 1; i <= upto; i++) {
          const line = addLogLine(events[i], true);
          const dot = dots[i];
          if (dot && !reduced) { dot.classList.remove('asim-pop'); void dot.offsetWidth; dot.classList.add('asim-pop'); }
          const meter = meters[events[i].cat];
          if (meter) { meter.tile.classList.remove('asim-flash'); void meter.tile.offsetWidth; meter.tile.classList.add('asim-flash'); }
          void line;
        }
        lastShown = upto;
      }
      dots.forEach((dot, i) => dot.classList.toggle('is-past', events[i].t <= t));
      log.scrollTop = log.scrollHeight;
      const c = counts(t);
      for (const id of Object.keys(meters)) tween(meters[id], c[id]);
      const reached = new Set(events.filter(ev => ev.t <= t).map(ev => ev.cat));
      CATS.forEach(cat => stageNodes[cat.id].classList.toggle('is-on', reached.has(cat.id)));
      now.replaceChildren();
      if (t >= span) {
        const parts = [`${c.proc} tiến trình`, `${c.drop} tệp thực thi được thả`, `${c.persist} điểm tự khởi động`, `${c.evade} thao tác né tránh`, `${c.encrypt} tệp bị mã hóa/hủy`, `${c.net} đích IP có kết nối`];
        el(now, 'b', 'Tóm tắt toàn bộ phiên: ');
        now.append(`trong ${(span / 1000).toFixed(1)} giây mẫu tạo ra ${parts.join(', ')}.`);
        now.dataset.tone = 'bad';
      } else if (upto >= 0) {
        const cur = events[upto].cat;
        now.dataset.tone = catOf(cur).tone;
        el(now, 'b', `${catOf(cur).label}: `);
        now.append(`${INFO[cur][0]} `);
        el(now, 'small', `ATT&CK ${INFO[cur][1]}`);
      }
    }
    function stop() {
      playing = false;
      clearInterval(timer);
      playBtn.textContent = cursor >= span ? '▶ Phát lại' : '▶ Phát';
    }
    function play() {
      if (cursor >= span) { lastShown = -1; render(0, false); }
      playing = true;
      playBtn.textContent = '⏸ Tạm dừng';
      const tick = 60;
      timer = setInterval(() => {
        const next = Math.min(span, cursor + (span / realMs) * tick * speed);
        render(next, true);
        if (next >= span) stop();
      }, tick);
    }
    playBtn.addEventListener('click', () => (playing ? stop() : play()));
    speedBtn.addEventListener('click', () => {
      speed = speeds[(speeds.indexOf(speed) + 1) % speeds.length];
      speedBtn.textContent = `${speed}×`;
    });
    resetBtn.addEventListener('click', () => { stop(); lastShown = -1; render(0, false); play(); });
    scrub.addEventListener('input', () => { if (playing) stop(); render(Number(scrub.value), false); });

    // Trạng thái ban đầu: giảm chuyển động thì hiện luôn kết quả cuối; ngược lại phát khi cuộn tới
    if (reduced) { render(span, false); playBtn.textContent = '▶ Phát lại'; }
    else {
      render(0, false);
      let started = false;
      const begin = () => { if (!started) { started = true; setTimeout(play, 400); } };
      if ('IntersectionObserver' in window) {
        const io = new IntersectionObserver(entries => { if (entries.some(e => e.isIntersecting)) { io.disconnect(); begin(); } }, { threshold: 0.35 });
        io.observe(box);
      } else begin();
    }
  };
})();
