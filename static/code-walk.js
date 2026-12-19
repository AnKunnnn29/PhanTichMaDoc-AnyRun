/* Phân tích mã lệnh: từng hành vi -> đoạn assembly quanh lệnh CALL -> API -> tác động.
   Chỉ hiển thị dữ liệu Ghidra đã lưu cùng hồ sơ; listing chứng minh mã có trong tệp, không chứng minh đã chạy. */
(function () {
  const API_MEANING = {
    CryptEncrypt: 'mã hóa một khối dữ liệu bằng khóa đã tạo', BCryptEncrypt: 'mã hóa dữ liệu bằng CNG', CryptGenKey: 'sinh khóa mã hóa mới',
    CryptImportKey: 'nhập khóa vào nhà cung cấp mã hóa', CryptDeriveKey: 'dẫn xuất khóa từ dữ liệu băm', CryptAcquireContext: 'mở nhà cung cấp mã hóa của Windows',
    CryptUnprotectData: 'giải mã dữ liệu DPAPI (thường là mật khẩu/cookie đã lưu)', GetAsyncKeyState: 'đọc trạng thái phím bấm (keylogger)',
    SetWindowsHookEx: 'cài hook bắt sự kiện bàn phím/chuột', GetClipboardData: 'đọc nội dung clipboard', BitBlt: 'chụp ảnh màn hình',
    RegSetValue: 'ghi một giá trị vào registry', CreateService: 'tạo dịch vụ Windows mới', StartService: 'khởi chạy dịch vụ', RegCreateKey: 'tạo khóa registry',
    IsDebuggerPresent: 'kiểm tra có trình gỡ lỗi đang gắn vào không', CheckRemoteDebuggerPresent: 'kiểm tra trình gỡ lỗi từ xa',
    CreateRemoteThread: 'tạo luồng trong tiến trình khác (tiêm mã)', WriteProcessMemory: 'ghi dữ liệu vào bộ nhớ tiến trình khác',
    VirtualAllocEx: 'cấp vùng nhớ trong tiến trình khác', NtUnmapViewOfSection: 'gỡ ánh xạ bộ nhớ (process hollowing)',
    CreateProcess: 'tạo tiến trình mới', WinExec: 'chạy một lệnh', ShellExecute: 'mở tệp/chương trình qua shell',
    FindResource: 'tìm tài nguyên nhúng trong chính tệp', LoadResource: 'nạp tài nguyên nhúng vào bộ nhớ', URLDownloadToFile: 'tải tệp từ URL xuống đĩa', WriteFile: 'ghi dữ liệu ra tệp',
    InternetOpen: 'khởi tạo phiên HTTP', InternetOpenUrl: 'mở một URL (thường dùng để kiểm tra kill-switch hoặc tải về)', InternetConnect: 'kết nối tới máy chủ',
    HttpSendRequest: 'gửi yêu cầu HTTP', WinHttpConnect: 'kết nối tới máy chủ qua WinHTTP', WSAStartup: 'khởi tạo thư viện socket', socket: 'tạo socket mạng',
    connect: 'kết nối socket tới địa chỉ đích', send: 'gửi dữ liệu qua socket', recv: 'nhận dữ liệu qua socket', gethostbyname: 'phân giải tên miền',
    GetAdaptersInfo: 'liệt kê card mạng (dò mạng nội bộ)', NetShareEnum: 'liệt kê thư mục chia sẻ mạng', WNetAddConnection2: 'kết nối tới tài nguyên chia sẻ',
    LoadLibrary: 'nạp DLL lúc chạy', GetProcAddress: 'lấy địa chỉ hàm lúc chạy (giấu API)', VirtualAlloc: 'cấp vùng nhớ mới', VirtualProtect: 'đổi quyền vùng nhớ (thường để chạy mã giải nén)',
  };
  const MNEMONIC = {
    push: 'đẩy tham số lên stack để chuẩn bị gọi hàm', mov: 'nạp giá trị/tham số vào thanh ghi hoặc bộ nhớ', lea: 'tính địa chỉ (thường trỏ tới chuỗi hoặc biến)',
    call: 'GỌI HÀM', test: 'kiểm tra giá trị trả về', cmp: 'so sánh hai giá trị', jz: 'nhảy nếu bằng 0 (thường là nhánh lỗi)', je: 'nhảy nếu bằng nhau',
    jnz: 'nhảy nếu khác 0', jne: 'nhảy nếu khác nhau', jmp: 'nhảy không điều kiện', xor: 'xóa thanh ghi hoặc trộn bit', add: 'cộng (thường dọn stack sau lời gọi)',
    sub: 'trừ (thường cấp chỗ trên stack)', pop: 'lấy giá trị từ stack', ret: 'kết thúc hàm, trả quyền điều khiển', nop: 'không làm gì',
  };
  const baseApi = name => (name || '').replace(/(Ex)?[AW]$/, m => '').replace(/Ex$/, '');
  const meaning = api => API_MEANING[api] || API_MEANING[baseApi(api)] || null;
  const el = (parent, tag, text, cls) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    parent.append(node);
    return node;
  };
  const reduceMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function explain(row, site) {
    const op = String(row.text || '').trim().split(/\s+/)[0].toLowerCase();
    if (row.is_call) {
      const m = meaning(site.base_api) || meaning(site.api);
      return `GỌI ${site.api || 'API'}${m ? ': ' + m : ''}.`;
    }
    const note = MNEMONIC[op];
    if (!note) return 'Lệnh hỗ trợ trong luồng chuẩn bị/kiểm tra kết quả.';
    const text = note.charAt(0).toUpperCase() + note.slice(1);
    return row.comment ? `${text}. Toán hạng trỏ tới: ${row.comment}.` : `${text}.`;
  }

  window.renderCodeWalk = function (root, data) {
    const behaviors = data.static_analysis?.code_evidence?.behaviors || [];
    if (!behaviors.length) return;
    const observed = new Map((data.impact_analysis?.categories || []).map(c => [c.id, c.title || c.id]));
    const sites = behaviors.reduce((n, b) => n + b.call_sites.length, 0);
    const matched = behaviors.filter(b => observed.has(b.id)).length;
    const sample = data.static_analysis;

    const box = el(root, 'section', null, 'cwalk');
    const head = el(box, 'div', null, 'cwalk-head');
    const title = el(head, 'div');
    el(title, 'h3', 'Phân tích mã lệnh');
    el(title, 'p', `${sample.filename || 'Mẫu'} · ${[sample.executable_format, sample.language].filter(Boolean).join(' ')} · ${(sample.tool || '').trim()}`, 'cwalk-sub');
    const figs = el(head, 'div', null, 'cwalk-figs');
    for (const [value, label, tone] of [[behaviors.length, 'Hành vi trong mã'], [sites, 'Vị trí gọi API'], [matched, 'Khớp sandbox', 'ok']]) {
      const f = el(figs, 'div', null, tone ? `is-${tone}` : '');
      el(f, 'b', String(value));
      f.append(label);
    }
    if (!sample.hash_match) el(box, 'p', 'Cảnh báo: hash của mẫu không có trong hồ sơ sandbox này, chưa chứng minh đây là cùng một tệp.', 'cwalk-warn');

    const layout = el(box, 'div', null, 'cwalk-body');
    const list = el(layout, 'div', null, 'cwalk-list');
    const view = el(layout, 'div', null, 'cwalk-view');
    let timer = 0;

    function select(behavior, button) {
      clearInterval(timer);
      list.querySelectorAll('.is-selected').forEach(n => n.classList.remove('is-selected'));
      button.classList.add('is-selected');
      view.replaceChildren();
      const site = behavior.call_sites[0];
      const impact = observed.get(behavior.id);

      const chain = el(view, 'ol', null, 'cwalk-chain');
      const steps = [
        ['Mã lệnh', site ? `${site.address || ''} trong ${site.function || 'hàm không tên'}` : 'chưa có vị trí gọi'],
        ['API', site ? `${site.library ? site.library + '::' : ''}${site.api}` : behavior.apis.map(a => a.name).join(', ')],
        ['Hành vi', `${behavior.title} · ${behavior.tactic}`],
        ['Tác động', impact ? `Sandbox đã quan sát: ${impact}` : 'Chưa thấy trong sandbox'],
      ];
      steps.forEach(([k, v], i) => {
        const li = el(chain, 'li', null, i === 3 ? (impact ? 'is-ok' : 'is-none') : '');
        el(li, 'small', k);
        el(li, 'span', v);
      });
      el(view, 'p', impact ? 'Mã có lệnh gọi này và sandbox cũng ghi nhận hành vi tương ứng.'
        : 'Đây là năng lực có trong mã; sandbox không ghi nhận nhóm tác động tương ứng nên chưa phải hành vi đã xảy ra.', `cwalk-status ${impact ? 'is-ok' : 'is-none'}`);
      if (!site) return;

      if (behavior.apis.length) el(view, 'p', behavior.apis.map(a => `${a.name} ×${a.call_count}`).join(' · '), 'cwalk-apis');
      const tabs = el(view, 'div', null, 'cwalk-sites');
      const code = el(view, 'div', null, 'cwalk-code');
      const note = el(view, 'p', null, 'cwalk-note');
      const controls = el(view, 'div', null, 'cwalk-controls');
      const play = el(controls, 'button', '▶ Phát từng lệnh', 'btn btn-outline');
      play.type = 'button';

      function show(siteIndex) {
        clearInterval(timer);
        const s = behavior.call_sites[siteIndex];
        tabs.querySelectorAll('button').forEach((n, i) => n.classList.toggle('is-selected', i === siteIndex));
        code.replaceChildren();
        note.textContent = 'Bấm một dòng để xem giải thích, hoặc phát từng lệnh.';
        const rows = (s.instructions || []).map(row => {
          const line = el(code, 'div', null, `cwalk-line${row.is_call ? ' is-call' : ''}`);
          el(line, 'span', row.address || '', 'cwalk-addr');
          el(line, 'span', String(row.bytes || '').split(/\s+/).slice(0, 6).join(' '), 'cwalk-bytes');
          el(line, 'span', row.text || '', 'cwalk-text');
          if (row.comment) el(line, 'span', `; ${row.comment}`, 'cwalk-comment');
          const activate = () => {
            code.querySelectorAll('.is-active').forEach(n => n.classList.remove('is-active'));
            line.classList.add('is-active');
            note.textContent = explain(row, s);
          };
          line.tabIndex = 0;
          line.addEventListener('click', activate);
          line.addEventListener('keydown', e => { if (e.key === 'Enter') activate(); });
          return { line, activate };
        });
        play.onclick = () => {
          clearInterval(timer);
          rows.forEach(r => r.line.classList.remove('is-seen', 'is-active'));
          if (reduceMotion()) { rows.forEach(r => r.line.classList.add('is-seen')); return; }
          let i = 0;
          timer = setInterval(() => {
            if (i >= rows.length) { clearInterval(timer); return; }
            rows[i].line.classList.add('is-seen');
            rows[i].activate();
            i++;
          }, 900);
        };
        rows.forEach(r => r.line.classList.add('is-seen'));
      }
      behavior.call_sites.slice(0, 6).forEach((s, i) => {
        const tab = el(tabs, 'button', `${s.api || 'API'} @ ${s.address || '?'}`, 'cwalk-site');
        tab.type = 'button';
        tab.addEventListener('click', () => show(i));
      });
      show(0);
    }

    behaviors.forEach((behavior, index) => {
      const hit = observed.has(behavior.id);
      const button = el(list, 'button', null, 'cwalk-card');
      button.type = 'button';
      el(button, 'strong', behavior.title);
      el(button, 'small', `${behavior.tactic} · ${behavior.call_sites.length} vị trí gọi`);
      el(button, 'span', hit ? 'Khớp sandbox' : 'Chỉ có trong mã', `cwalk-tag ${hit ? 'is-ok' : 'is-none'}`);
      button.addEventListener('click', () => select(behavior, button));
      if (index === 0) select(behavior, button);
    });
    el(box, 'p', data.static_analysis.code_evidence.note || '', 'cwalk-sub');
  };
})();
