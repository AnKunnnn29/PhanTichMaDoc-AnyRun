/* Dải quy trình động cho trang Bắt đầu và Nhập dữ liệu. Nội dung phản ánh đúng các bước của pipeline. */
(function () {
  const STAGES = [
    ['01', 'Nhập báo cáo', 'Any.Run JSON / MD / HTML hoặc Task ID'],
    ['02', 'Trích bằng chứng', 'Mỗi dòng có nguồn, trang và đường dẫn'],
    ['03', 'Dựng hành vi', 'Tiến trình, tệp, mạng, ATT&CK'],
    ['04', 'Khuyến nghị', 'Agent chỉ kết luận khi có dẫn chứng'],
    ['05', 'Duyệt & xuất', 'Người duyệt, IOC cho SIEM, PDF/JSON'],
  ];
  function strip() {
    const box = document.createElement('ol');
    box.className = 'flow-strip';
    box.setAttribute('aria-label', 'Quy trình phân tích');
    STAGES.forEach(([n, title, note], i) => {
      const li = document.createElement('li');
      li.style.setProperty('--i', i);
      const num = document.createElement('span'); num.className = 'flow-n'; num.textContent = n;
      const t = document.createElement('b'); t.textContent = title;
      const d = document.createElement('small'); d.textContent = note;
      li.append(num, t, d);
      box.append(li);
    });
    return box;
  }
  function mount() {
    const home = document.querySelector('#page-home .overview-heading');
    if (home && !document.querySelector('#page-home .flow-strip')) home.after(strip());
    const analyze = document.querySelector('#page-analyze > .topbar');
    if (analyze && !document.querySelector('#page-analyze .flow-strip')) analyze.after(strip());
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount); else mount();
})();
