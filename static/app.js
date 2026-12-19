// ── State ────────────────────────────────────────────────────────────────────
let G = {
  data: null,
  apiKey: localStorage.getItem('ir_apikey') || '',
  aiController: null,
  aiRequestId: 0
};
const LAST_ANALYSIS_KEY = 'ir_last_analysis_payload';
const CASE_CLOSED_KEY = 'ir_case_closed';

window.onload = async () => {
  // Auto-load API key từ backend nếu có
  await loadConfigFromBackend();

  if (G.apiKey) document.getElementById('api-key-input').value = G.apiKey;
  document.getElementById('hist-key').value = G.apiKey;
  if (restoreLastAnalysis()) {
    // Re-saving the restored case can take a second; show the overview now and refresh once it is stored.
    loadHistory();
    persistCurrentAnalysis('browser:restore').then(loadHistory);
  } else {
    await restoreLatestFromServer();
    await loadHistory();
  }
  await loadGhidraStatus();
  animateCards(document);
};

async function loadConfigFromBackend() {
  try {
    const r = await fetch('/api/config');
    const j = await r.json();
    G.serverKey = Boolean(j.ok && j.data.has_api_key);
    if (G.serverKey) {
      // Key nằm trong .env máy chủ; để trống ô nhập thì backend tự dùng key đó
      document.getElementById('api-key-input').placeholder = 'Đang dùng API key trong .env máy chủ (có thể nhập key khác)';
    }
    if (localStorage.getItem('ir_apikey')) {
      // Fallback về localStorage nếu có
      G.apiKey = localStorage.getItem('ir_apikey');
      console.log('✅ Loaded API key from localStorage');
    }
  } catch (e) {
    console.warn('Could not load config from backend:', e);
    // Fallback về localStorage
    G.apiKey = localStorage.getItem('ir_apikey') || '';
  }
}

// ── Navigation ───────────────────────────────────────────────────────────────
function openImportJson() {
  switchTab('tab-import');
}

function showDashboard() {
  showPage('dashboard', document.querySelector('[data-page=dashboard]'));
}

function animateCards(scope = document) {
  const items = scope.querySelectorAll('.card, .ghidra-panel, .stat-box, .topic-stage, .home-card, .home-metric, .flow-step, .action-card, .mitre-chip');
  items.forEach((item, idx) => {
    item.classList.remove('stagger-item');
    item.style.setProperty('--delay', `${Math.min(idx * 45, 360)}ms`);
    void item.offsetWidth;
    item.classList.add('stagger-item');
  });
}

// ── Toast ─────────────────────────────────────────────────────────────────────
function toast(msg, type = 'ok') {
  const el = document.getElementById('toast');
  el.textContent = (type === 'ok' ? '✅ ' : '❌ ') + msg;
  el.className = 'show ' + type;
  setTimeout(() => el.className = '', 3500);
}

// ── Save API key ──────────────────────────────────────────────────────────────
function saveKey() {
  G.apiKey = document.getElementById('api-key-input').value.trim();
  localStorage.setItem('ir_apikey', G.apiKey);
  document.getElementById('hist-key').value = G.apiKey;
  toast('Đã lưu API key');
}

function getKey() {
  return document.getElementById('api-key-input').value.trim() || G.apiKey;
}

// ── Loading helpers ───────────────────────────────────────────────────────────
function showLoading(msg = 'Đang phân tích...') {
  const loading = document.getElementById('analyze-loading');
  loading.style.display = 'block';
  loading.setAttribute('aria-busy', 'true');
  document.getElementById('loading-msg').textContent = msg;
}
function hideLoading() {
  const loading = document.getElementById('analyze-loading');
  loading.style.display = 'none';
  loading.setAttribute('aria-busy', 'false');
}

// ── API calls ─────────────────────────────────────────────────────────────────
async function runDemo(malware = 'emotet') {
  showPage('analyze', document.querySelector('[data-page=analyze]'));
  showLoading(`Đang tải dữ liệu demo ${malware.toUpperCase()}...`);
  try {
    const r = await fetch(`/api/demo/${malware}`);
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    renderAll(j.data);
    showDashboard();
    toast(`Demo ${malware.toUpperCase()} đã tải xong!`);
  } catch (e) { toast(e.message, 'err'); }
  finally { hideLoading(); }
}

async function analyzeTask() {
  const taskRef = document.getElementById('task-uuid').value.trim();
  const uuid = extractTaskUuid(taskRef);
  const panel = document.getElementById('task-error');
  panel.hidden = true;
  document.getElementById('task-error-message').textContent = '';
  if (!uuid) return toast('Nhập liên kết Any.Run hoặc Task ID hợp lệ.', 'err');
  const key = getKey();
  showLoading(key ? 'Đang lấy báo cáo từ Any.Run API…' : 'Đang kiểm tra trang công khai từ Any.Run…');
  try {
    const response = await fetch('/api/analyze', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({api_key:key, task_id:uuid, task_ref:taskRef})
    });
    const result = await response.json();
    if (!result.ok) throw new Error(result.error || 'Chưa tải được báo cáo.');
    renderAll(result.data); showDashboard(); toast('Phân tích hoàn tất!');
  } catch (error) {
    document.getElementById('task-error-message').textContent = error.message;
    panel.hidden = false;
    panel.scrollIntoView({block:'nearest'});
  } finally { hideLoading(); }
}

function extractTaskUuid(value) {
  const match = String(value || '').match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i);
  return match ? match[0] : '';
}

// Submit URL chỉ lấy UUID
async function submitURLOnly() {
  const key = getKey(), url = document.getElementById('submit-url').value.trim();
  if (!key && !G.serverKey) return toast('Nhập API key trước', 'err');
  if (!url) return toast('Nhập URL', 'err');
  document.getElementById('url-result').innerHTML = '<div style="color:var(--text2);font-size:13px">Đang submit...</div>';
  try {
    const r = await fetch('/api/submit/url', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({api_key:key, url}) });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    document.getElementById('url-result').innerHTML =
      `<div style="color:var(--green);font-size:13px">✅ Đã submit!<br>
       <span style="color:var(--text2)">Task UUID (dán vào tab Task UUID sau 1-3 phút):</span><br>
       <code style="color:var(--accent);cursor:pointer" onclick="copyEncoded('${encodeURIComponent(String(j.task_id)).replace(/'/g, '%27')}')">${j.task_id}</code></div>`;
    toast('Đã submit URL!');
  } catch(e) { toast(e.message, 'err'); }
}

// Submit URL → tự chờ → tự phân tích (như main.py --url)
async function submitAnalyzeURL() {
  const key = getKey(), url = document.getElementById('submit-url').value.trim();
  if (!key && !G.serverKey) return toast('Nhập API key trước', 'err');
  if (!url) return toast('Nhập URL', 'err');
  document.getElementById('url-result').innerHTML = '';
  try {
    const r = await fetch('/api/submit_analyze/url', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({api_key:key, url}) });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    toast('Đã submit! Đang chờ sandbox...');
    startPolling(j.task_id);
  } catch(e) { toast(e.message, 'err'); }
}

// Submit File chỉ lấy UUID
async function submitFileOnly() {
  const key = getKey();
  if (!key && !G.serverKey) return toast('Nhập API key trước', 'err');
  if (!selectedFile) return toast('Chọn file trước', 'err');
  const fd = new FormData();
  fd.append('api_key', key);
  fd.append('file', selectedFile);
  document.getElementById('file-result').innerHTML = '<div style="color:var(--text2);font-size:13px">Đang upload...</div>';
  try {
    const r = await fetch('/api/submit/file', { method:'POST', body:fd });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    document.getElementById('file-result').innerHTML =
      `<div style="color:var(--green);font-size:13px">✅ Đã submit!<br>
       <code style="color:var(--accent);cursor:pointer" onclick="copyEncoded('${encodeURIComponent(String(j.task_id)).replace(/'/g, '%27')}')">${j.task_id}</code></div>`;
    toast('Đã submit file!');
  } catch(e) { toast(e.message, 'err'); }
}

// Submit File → tự chờ → tự phân tích (như main.py --file)
async function submitAnalyzeFile() {
  const key = getKey();
  if (!key && !G.serverKey) return toast('Nhập API key trước', 'err');
  if (!selectedFile) return toast('Chọn file trước', 'err');
  const fd = new FormData();
  fd.append('api_key', key);
  fd.append('file', selectedFile);
  document.getElementById('file-result').innerHTML = '';
  try {
    const r = await fetch('/api/submit_analyze/file', { method:'POST', body:fd });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    toast('Đã submit! Đang chờ sandbox...');
    startPolling(j.task_id);
  } catch(e) { toast(e.message, 'err'); }
}

// Polling progress bar (dùng cho submit_analyze)
let _pollTimer = null;
function startPolling(task_id) {
  showPage('analyze', document.querySelector('[data-page=analyze]'));
  document.getElementById('progress-panel').style.display = 'block';
  document.getElementById('progress-task').textContent = task_id;
  setProgress(5);
  document.getElementById('progress-pct').textContent = '5%';
  document.getElementById('progress-msg').textContent = 'Đã submit lên Any.Run sandbox...';
  if (_pollTimer) clearInterval(_pollTimer);
  _pollTimer = setInterval(async () => {
    try {
      const r = await fetch(`/api/task_status/${task_id}`);
      const j = await r.json();
      if (!j.ok) { clearInterval(_pollTimer); return; }
      setProgress(j.progress);
      document.getElementById('progress-pct').textContent = j.progress + '%';
      document.getElementById('progress-msg').textContent = j.message;
      if (j.status === 'done') {
        clearInterval(_pollTimer);
        document.getElementById('progress-panel').style.display = 'none';
        renderAll(j.data);
        showDashboard();
        toast('Phân tích hoàn tất!');
      } else if (j.status === 'error') {
        clearInterval(_pollTimer);
        document.getElementById('progress-panel').style.display = 'none';
        toast('Lỗi: ' + j.message, 'err');
      }
    } catch(e) { /* mạng tạm lỗi, thử lại */ }
  }, 5000);
}

function setProgress(progress) {
  const pct = Math.max(0, Math.min(100, Number(progress) || 0));
  const bar = document.getElementById('progress-bar');
  const track = bar?.parentElement;
  if (bar) bar.style.transform = `scaleX(${pct / 100})`;
  if (track) track.setAttribute('aria-valuenow', String(Math.round(pct)));
}

// Mở thư mục reports
async function openReports() {
  await fetch('/api/open_reports');
  toast('Đã mở thư mục reports!');
}

let selectedFile = null;
let selectedReportJson = null;
let selectedIocJson = null;
let selectedGhidraFile = null;

function handleJsonSelect(inp, kind) {
  const file = inp.files[0] || null;
  if (kind === 'report') selectedReportJson = file;
  if (kind === 'ioc') selectedIocJson = file;
  const reportName = selectedReportJson ? selectedReportJson.name : 'chưa chọn Results .md / JSON / HTML report';
  const iocName = selectedIocJson ? selectedIocJson.name : 'không có IOC JSON riêng';
  document.getElementById('json-import-result').textContent = `Report: ${reportName} | IOC: ${iocName}`;
}

async function analyzeJsonImport() {
  if (!selectedReportJson) return toast('Chọn file Any.Run Results .md, JSON hoặc trang báo cáo .html trước', 'err');
  const fd = new FormData();
  fd.append('report_file', selectedReportJson);
  if (selectedIocJson) fd.append('ioc_file', selectedIocJson);
  const supplemental = document.getElementById('supplemental-text')?.value.trim();
  if (supplemental) fd.append('supplemental_text', supplemental);
  showLoading('Đang import report và tạo IR playbook...');
  try {
    const r = await fetch('/api/analyze/json', { method:'POST', body:fd });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    renderAll(j.data);
    showDashboard();
    toast('Import report hoàn tất!');
  } catch(e) { toast(e.message, 'err'); }
  finally { hideLoading(); }
}

function handleFileSelect(inp) {
  selectedFile = inp.files[0];
  if (selectedFile) document.getElementById('file-name').textContent = '' + selectedFile.name;
}

function handleUploadZoneKey(e) {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  e.preventDefault();
  document.getElementById('file-input').click();
}
function handleDrop(e) {
  e.preventDefault();
  document.getElementById('drop-zone').classList.remove('dragover');
  selectedFile = e.dataTransfer.files[0];
  if (selectedFile) document.getElementById('file-name').textContent = '' + selectedFile.name;
}

function handleGhidraSelect(inp) {
  selectedGhidraFile = inp.files[0] || null;
  updateGhidraFilePreview();
}

function handleGhidraZoneKey(e) {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  e.preventDefault();
  document.getElementById('ghidra-file-input').click();
}

function handleGhidraDrop(e) {
  e.preventDefault();
  document.getElementById('ghidra-drop-zone').classList.remove('dragover');
  selectedGhidraFile = e.dataTransfer.files[0] || null;
  const input = document.getElementById('ghidra-file-input');
  try {
    if (input && e.dataTransfer.files.length) input.files = e.dataTransfer.files;
  } catch (_err) {
    // Some browsers keep input.files read-only; selectedGhidraFile is enough for submit.
  }
  updateGhidraFilePreview();
}

function updateGhidraFilePreview() {
  const nameEl = document.getElementById('ghidra-file-name');
  const result = document.getElementById('ghidra-result');
  const zone = document.getElementById('ghidra-drop-zone');
  if (!selectedGhidraFile) {
    if (nameEl) nameEl.textContent = 'Kéo thả mẫu local hoặc nhấn để chọn';
    zone?.classList.remove('has-file');
    return;
  }
  if (nameEl) nameEl.textContent = selectedGhidraFile.name;
  zone?.classList.add('has-file');
  if (result) {
    result.innerHTML = `
      <div class="ghidra-selection inline-note">
        <b>${esc(selectedGhidraFile.name)}</b>
        <span>${formatFileSize(selectedGhidraFile.size)} • sẵn sàng phân tích local</span>
      </div>`;
  }
}

function setGhidraTimeout(seconds) {
  const input = document.getElementById('ghidra-timeout');
  if (input) input.value = seconds;
  document.querySelectorAll('.timeout-presets .chip-btn').forEach(btn => {
    btn.classList.toggle('active', btn.textContent.includes(String(seconds)));
  });
}

async function loadGhidraStatus() {
  const statusEl = document.getElementById('ghidra-status');
  if (!statusEl) return;
  statusEl.className = 'ghidra-status checking';
  statusEl.innerHTML = '<span class="status-dot"></span><b>Đang kiểm tra công cụ phân tích</b>';
  try {
    const r = await fetch('/api/ghidra/status');
    const j = await r.json();
    if (!j.ok) throw new Error(j.error || 'Không kiểm tra được Ghidra');
    const s = j.data;
    statusEl.className = 'ghidra-status ' + (s.available ? 'ok' : 'warn');
    statusEl.innerHTML = s.available
      ? `<span class="status-dot"></span><b>Ghidra đã sẵn sàng</b><small>${s.configured_by === 'project' ? 'Đang dùng bộ công cụ trong dự án' : 'Đã kết nối công cụ phân tích'}</small>`
      : `<span class="status-dot"></span><b>${s.installed ? 'Cần chuẩn bị Java' : 'Chưa có bộ công cụ'}</b><small>${esc(s.setup_hint)}</small>`;
  } catch (e) {
    statusEl.className = 'ghidra-status warn';
    statusEl.innerHTML = `<span class="status-dot"></span><b>Lỗi kiểm tra</b><small>${esc(e.message)}</small>`;
  }
}

async function analyzeGhidraFile() {
  if (!selectedGhidraFile) return toast('Chọn file mẫu để phân tích Ghidra trước', 'err');
  const fd = new FormData();
  fd.append('sample_file', selectedGhidraFile);
  fd.append('timeout', document.getElementById('ghidra-timeout')?.value || '180');
  if (G.data?.case_id) fd.append('case_id', G.data.case_id);
  document.getElementById('ghidra-result').innerHTML = `
    <div class="ghidra-loading loading-wrap compact">
      <div class="spinner"></div>
      <p>Đang phân tích tĩnh local...</p>
      <div class="ghidra-loading-steps">
        <span>Hash</span><span>Entropy</span><span>Strings</span><span>Ghidra headless</span>
      </div>
    </div>`;
  try {
    const r = await fetch('/api/ghidra/analyze', { method: 'POST', body: fd });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    renderGhidraResult(j.data);
    if (j.data.static_analysis && G.data) {
      G.data.static_analysis = j.data.static_analysis;
      renderEvidencePanel(G.data);
    }
    if (j.data.ghidra?.status !== 'ok') {
      toast('Đã có kết quả kiểm tra tệp. Ghidra chưa xuất được báo cáo.', 'err');
    } else {
      toast(j.data.static_analysis ? 'Đã gắn đoạn mã vào hồ sơ đang mở' : 'Phân tích tĩnh hoàn tất!');
    }
  } catch (e) {
    document.getElementById('ghidra-result').innerHTML = `<div class="inline-note danger">${esc(e.message)}</div>`;
    toast(e.message, 'err');
  }
}

let selectedGhidraJson = null;

function handleGhidraJsonSelect(inp) {
  selectedGhidraJson = inp.files[0] || null;
  const nameEl = document.getElementById('ghidra-json-name');
  if (nameEl) nameEl.textContent = selectedGhidraJson ? selectedGhidraJson.name : 'Chưa chọn file JSON';
}

async function importGhidraResult() {
  if (!selectedGhidraJson) return toast('Chọn file result.json từ máy ảo trước', 'err');
  if (!G.data?.case_id) return toast('Mở một hồ sơ sandbox trước khi gắn kết quả', 'err');
  const fd = new FormData();
  fd.append('result_file', selectedGhidraJson);
  fd.append('case_id', G.data.case_id);
  document.getElementById('ghidra-result').innerHTML = `
    <div class="ghidra-loading loading-wrap compact"><div class="spinner"></div><p>Đang nhập kết quả từ máy ảo...</p></div>`;
  try {
    const r = await fetch('/api/ghidra/import', { method: 'POST', body: fd });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    const rec = j.data.static_analysis;
    G.data.static_analysis = rec;
    renderGhidraResult({
      triage: { filename: rec.filename, sha256: rec.sha256, md5: rec.md5, size: rec.size },
      ghidra: { status: 'ok', summary: { language: rec.language, executable_format: rec.executable_format } },
      ir_enrichment: {}, code_evidence: rec.code_evidence, static_analysis: rec,
    });
    renderEvidencePanel(G.data);
    toast(rec.hash_match ? 'Đã gắn kết quả; hash khớp hồ sơ' : 'Đã gắn kết quả (hash không khớp hồ sơ)');
  } catch (e) {
    document.getElementById('ghidra-result').innerHTML = `<div class="inline-note danger">${esc(e.message)}</div>`;
    toast(e.message, 'err');
  }
}

function asmSiteHtml(site) {
  const lines = String(site.listing || '').split(/\r?\n/)
    .map(line => line.startsWith('>>') ? `<span class="asm-call">${esc(line)}</span>` : esc(line)).join('\n');
  return `<p class="asm-caption">${esc(site.library || '?')}::${esc(site.api)} gọi tại <code>${esc(site.address)}</code>
    trong hàm <code>${esc(site.function || 'không thuộc hàm nào')}</code></p>
    <pre class="code-block asm-listing">${lines}</pre>`;
}

function codeEvidenceHtml(data) {
  const evidence = data.code_evidence;
  if (!evidence || (data.ghidra || {}).status !== 'ok') return '';
  const attached = data.static_analysis;
  const attachNote = attached
    ? (attached.hash_match
      ? '<div class="inline-note">Đã gắn vào hồ sơ đang mở; hash khớp.</div>'
      : '<div class="inline-note danger">Đã gắn vào hồ sơ đang mở, nhưng hash của mẫu không có trong hồ sơ.</div>')
    : (evidence.behaviors.length
      ? '<div class="inline-note">Chưa gắn vào hồ sơ nào. Mở hồ sơ trước rồi phân tích lại.</div>'
      : '');
  const behaviors = evidence.behaviors.map((b, i) => `
    <details class="action-card" ${i === 0 ? 'open' : ''}>
      <summary>${esc(b.title)} · ${esc(b.tactic)} · ${b.call_sites.length} vị trí gọi</summary>
      <div class="tag-list">${b.apis.map(a => `<span class="tag tag-hash">${esc(a.name)} ×${esc(a.call_count)}</span>`).join('')}</div>
      ${b.call_sites.slice(0, 1).map(asmSiteHtml).join('')}
      ${b.call_sites.length > 1 ? `<details class="fold"><summary>Xem ${b.call_sites.length - 1} vị trí gọi khác</summary>${b.call_sites.slice(1).map(asmSiteHtml).join('')}</details>` : ''}
    </details>`).join('');
  return `
    <div class="ghidra-panel">
      <div class="card-title">Đoạn mã thực hiện hành vi (assembly)</div>
      ${attachNote}
      <details class="fold"><summary>Cách hiểu đoạn mã này</summary><p>${esc(evidence.note || '')}</p></details>
      ${behaviors}
    </div>`;
}

function renderGhidraResult(data) {
  const triage = data.triage || {};
  const ghidra = data.ghidra || {};
  const summary = ghidra.summary || {};
  const enrich = data.ir_enrichment || {};
  const assessment = enrich.malicious_assessment || {};
  const entropy = Number(triage.entropy || 0);
  const iocTotal = ['urls', 'domains', 'ips', 'registry'].reduce((n, key) => n + ((triage[key] || []).length), 0);
  const suspiciousApis = [...(triage.suspicious_apis || []), ...(summary.suspicious_imports || [])];
  const uniqueApis = [...new Set(suspiciousApis)];
  const isGhidraOk = ghidra.status === 'ok';
  const riskLabel = entropy >= 7.2 ? 'Cao' : entropy >= 6.4 ? 'Trung bình' : 'Thấp';
  const riskClass = entropy >= 7.2 ? 'critical' : entropy >= 6.4 ? 'medium' : 'clean';
  const list = (items = [], cls = '') => {
    if (!items.length) return '<span class="empty-inline">Không có</span>';
    const visible = items.slice(0, 14).map(x => {
      const encoded = encodeURIComponent(String(x));
      return `<span class="tag ${cls}" onclick="copyText(decodeURIComponent('${encoded}'))">${esc(x)}</span>`;
    }).join('');
    const more = items.length > 14 ? `<span class="tag tag-more">+${items.length - 14}</span>` : '';
    return visible + more;
  };
  const kv = (label, value, mono = false) => `
    <div class="static-kv">
      <span>${label}</span>
      ${mono ? `<code>${esc(value || 'N/A')}</code>` : `<b>${esc(value || 'N/A')}</b>`}
    </div>`;
  const miniList = (items = [], limit = 8) => {
    if (!items.length) return '<li>Chưa có dữ liệu.</li>';
    return items.slice(0, limit).map(x => `<li>${esc(x)}</li>`).join('');
  };
  const ghidraState = isGhidraOk
    ? `<span class="badge clean">Ghidra OK</span>`
    : `<span class="badge medium">${esc(ghidra.status || 'not_configured')}</span>`;
  const assessmentClass = String(assessment.verdict || '').includes('cao') ? 'critical'
    : String(assessment.verdict || '').includes('nghi') || String(assessment.verdict || '').includes('dấu hiệu') ? 'medium'
    : 'clean';
  const evidenceList = (assessment.evidence || []).map(x => `<li>${esc(x)}</li>`).join('');
  const limitsList = (assessment.limits || []).map(x => `<li>${esc(x)}</li>`).join('');
  document.getElementById('ghidra-result').innerHTML = `
    <div class="ghidra-panel">
      <div class="card-title">Kết luận nhanh</div>
      <div class="ghidra-summary-grid compact">
        <div class="stat-box">
          <div class="val">${esc(assessment.verdict || 'Chưa đủ bằng chứng')}</div>
          <div class="lbl">Đánh giá mã độc</div>
          <span class="badge ${assessmentClass}">${esc(assessment.confidence || 'low')}</span>
        </div>
        <div class="stat-box">
          <div class="val">${enrich.dynamic_analysis ? 'Có' : 'Không'}</div>
          <div class="lbl">Dynamic analysis</div>
          <span class="badge ${enrich.dynamic_analysis ? 'clean' : 'medium'}">${enrich.dynamic_analysis ? 'runtime' : 'static only'}</span>
        </div>
      </div>
      <details class="fold"><summary>Dấu hiệu và giới hạn của phân tích tĩnh</summary>
      <div class="ghidra-detail-grid">
        <div>
          <b>Dấu hiệu đang có</b>
          <ul class="compact-list">${evidenceList || '<li>Chưa có dấu hiệu mạnh.</li>'}</ul>
        </div>
        <div>
          <b>Giới hạn cần nhớ</b>
          <ul class="compact-list">${limitsList || '<li>Cần sandbox/EDR để xác nhận hành vi khi chạy.</li>'}</ul>
        </div>
      </div>
      </details>
    </div>

    <div class="ghidra-summary-grid">
      <div class="stat-box">
        <div class="val">${esc(entropy ? entropy.toFixed(2) : 'N/A')}</div>
        <div class="lbl">Entropy</div>
        <span class="badge ${riskClass}">${riskLabel}</span>
      </div>
      <div class="stat-box">
        <div class="val">${iocTotal}</div>
        <div class="lbl">IOC tĩnh</div>
      </div>
      <div class="stat-box">
        <div class="val">${uniqueApis.length}</div>
        <div class="lbl">API đáng ngờ</div>
      </div>
      <div class="stat-box">
        <div class="val">${esc(summary.function_count ?? 'N/A')}</div>
        <div class="lbl">Functions</div>
        ${ghidra.duration_seconds ? `<span class="mini-metric">${esc(ghidra.duration_seconds)}s</span>` : ''}
      </div>
    </div>

    <div class="ghidra-detail-grid">
      <div class="ghidra-panel">
        <div class="card-title">Static triage</div>
        ${kv('File', triage.filename)}
        ${kv('Size', formatFileSize(triage.size))}
        ${kv('Type', triage.file_type)}
        ${kv('MD5', triage.md5, true)}
        ${kv('SHA1', triage.sha1, true)}
        ${kv('SHA256', triage.sha256, true)}
      </div>

      <div class="ghidra-panel">
        <div class="card-title">Ghidra headless</div>
        <div class="ghidra-state-row">${ghidraState}</div>
        ${kv('Format', summary.executable_format)}
        ${kv('Language', summary.language)}
        ${kv('Compiler', summary.compiler)}
        ${kv('Image base', summary.image_base, true)}
        ${kv('Entry point', summary.entry_point, true)}
        ${ghidra.error ? `<div class="inline-note danger">${esc(ghidra.error)}</div>` : ''}
      </div>
    </div>

    ${codeEvidenceHtml(data)}

    <div class="ghidra-panel">
      <div class="card-title">IOC tĩnh để đối chiếu Any.Run</div>
      <div class="ioc-grid">
        <div class="static-section"><b>URLs</b><div class="tag-list">${list(triage.urls, 'tag-url')}</div></div>
        <div class="static-section"><b>Domains</b><div class="tag-list">${list(triage.domains, 'tag-domain')}</div></div>
        <div class="static-section"><b>IPs</b><div class="tag-list">${list(triage.ips, 'tag-ip')}</div></div>
        <div class="static-section"><b>Registry</b><div class="tag-list">${list(triage.registry, 'tag-file')}</div></div>
      </div>
    </div>

    <details class="fold"><summary>Gợi ý dịch ngược và bước tiếp theo</summary>
    <div class="ghidra-detail-grid">
      <div class="ghidra-panel">
        <div class="card-title">Reverse engineering leads</div>
        <div class="static-section"><b>Suspicious APIs</b><div class="tag-list">${list(uniqueApis, 'tag-hash')}</div></div>
        <div class="static-section"><b>Imports</b><ul class="compact-list">${miniList(summary.imports, 10)}</ul></div>
        <div class="static-section"><b>Functions</b><ul class="compact-list">${miniList(summary.functions, 10)}</ul></div>
      </div>

      <div class="ghidra-panel">
        <div class="card-title">IR next steps</div>
        <ul class="ai-list">${(enrich.recommended_ir_actions || []).map(x => `<li>${esc(x)}</li>`).join('') || '<li>Đối chiếu hash, IOC và API với telemetry Any.Run/SIEM.</li>'}</ul>
      </div>
    </div>
    </details>`;
  animateCards(document.getElementById('ghidra-result'));
}


async function loadHistory() {
  const key = document.getElementById('hist-key').value.trim() || getKey();
  document.getElementById('history-content').innerHTML = '<div class="loading-wrap"><div class="spinner"></div><p>Đang tải lịch sử...</p></div>';
  try {
    const localRes = await fetch('/api/history/local');
    const localJson = await localRes.json();
    if (!localJson.ok) throw new Error(localJson.error);
    // Local cases are ready now; the Any.Run history call can be slow or refused, so it must not hold up the overview.
    window.WorkspaceUI?.setHistory(localJson.items || []);

    let anyrunTasks = [];
    let anyrunError = '';
    if (key || G.serverKey) {
      try {
        const r = await fetch('/api/history', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ api_key: key })
        });
        const j = await r.json();
        if (!j.ok) throw new Error(j.error);
        anyrunTasks = j.tasks || [];
      } catch (e) {
        anyrunError = e.message;
      }
    }
    renderCombinedHistory(localJson.items || [], anyrunTasks, anyrunError);
  } catch (e) {
    window.WorkspaceUI?.setError();
    document.getElementById('history-content').innerHTML = `<div class="card"><span style="color:var(--red)">${esc(e.message)}</span></div>`;
    toast(e.message, 'err');
  }
}

// ── Render functions ──────────────────────────────────────────────────────────
function renderAll(data, options = {}) {
  G.data = data;
  G.restored = Boolean(options.restored);
  saveLastAnalysis(data);
  renderDashboard(data);
  renderPlaybook(data);
  renderIOCs(data);
  renderAIProactive(data);
  renderEvidencePanel(data);
  if (!options.silent && data.cache?.hit) toast('Dùng lại lịch sử: ' + data.cache.reason);
}

function saveLastAnalysis(data) {
  try {
    localStorage.removeItem(CASE_CLOSED_KEY);
    localStorage.setItem(LAST_ANALYSIS_KEY, JSON.stringify(data));
  } catch (e) {
    console.warn('Không thể lưu phiên phân tích gần nhất:', e);
  }
}

async function persistCurrentAnalysis(source = 'browser') {
  if (!G.data) return false;
  try {
    const r = await fetch('/api/history/local/save', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ data: G.data, source })
    });
    const j = await r.json();
    return !!j.ok;
  } catch (e) {
    console.warn('Không thể đồng bộ lịch sử local:', e);
    return false;
  }
}

function restoreLastAnalysis() {
  try {
    const raw = localStorage.getItem(LAST_ANALYSIS_KEY);
    if (!raw) return false;
    const data = JSON.parse(raw);
    if (!data || !data.playbook || !data.threat) return false;
    G.data = data;
    G.restored = true;
    renderDashboard(data);
    renderPlaybook(data);
    renderIOCs(data);
    renderAIProactive(data);
    renderEvidencePanel(data);
    return true;
  } catch (e) {
    localStorage.removeItem(LAST_ANALYSIS_KEY);
    return false;
  }
}

async function restoreLatestFromServer() {
  // The analyst closed the case on purpose; do not reopen the newest one on reload.
  try { if (localStorage.getItem(CASE_CLOSED_KEY)) return; } catch (_) { /* storage may be blocked */ }
  try {
    const r = await fetch('/api/history/local/latest');
    const j = await r.json();
    if (!j.ok || !j.data) return;
    renderAll(j.data, { silent: true, restored: true });
  } catch (e) {
    // Không có lịch sử thì giữ màn hình chờ bình thường.
  }
}

function severityClass(lvl) {
  if (lvl >= 3) return 'critical';
  if (lvl === 2) return 'high';
  if (lvl === 1) return 'medium';
  return 'clean';
}
function severityColor(lvl) {
  const m = { critical:'var(--red)', high:'var(--orange)', medium:'var(--yellow)', clean:'var(--green)' };
  return m[severityClass(lvl)] || 'var(--text2)';
}

function clampScore(value, fallback = 0) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(0, Math.min(100, Math.round(n)));
}

function buildThreatGauge(score, lvl) {
  const pct = clampScore(score, Math.round((lvl / 4) * 100));
  return `
    <div class="threat-gauge" style="--gauge-pct:${pct};--gauge-color:${severityColor(lvl)}">
      <svg viewBox="0 0 120 120" aria-hidden="true">
        <circle class="gauge-track" cx="60" cy="60" r="50" pathLength="100"></circle>
        <circle class="gauge-value" cx="60" cy="60" r="50" pathLength="100"></circle>
      </svg>
      <div class="gauge-center"><b>${pct}</b><span>/100</span></div>
    </div>`;
}

function isValidFileHash(value) {
  return /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(String(value || '').trim());
}

function pickVirusTotalHash(fileInfo = {}) {
  return [fileInfo.sha256, fileInfo.sha1, fileInfo.md5].find(isValidFileHash) || '';
}

function renderHashValue(value) {
  return value ? esc(value) : '<span style="color:var(--text2)">N/A</span>';
}

function renderVirusTotalLink(fileInfo = {}) {
  const hash = pickVirusTotalHash(fileInfo);
  if (!hash) {
    return `<div style="margin-top:12px;font-size:12px;color:var(--yellow)">
      Không có hash hợp lệ để tra VirusTotal. Mục này có thể là URL analysis, import thiếu main-object hash, hoặc bản ghi lịch sử chỉ có metadata.
    </div>`;
  }
  return `<a href="https://www.virustotal.com/gui/file/${hash}" target="_blank" rel="noopener" title="Nếu VirusTotal trống: hash chưa từng được submit/public hoặc đây là hash demo/synthetic." style="display:inline-block;margin-top:12px;font-size:12px;color:var(--accent)">Xem trên VirusTotal</a>
    <div style="margin-top:6px;font-size:11px;color:var(--text2)">Tra cứu theo hash: <code>${esc(hash)}</code></div>`;
}

function formatFileSize(bytes) {
  const size = Number(bytes);
  if (!Number.isFinite(size) || size <= 0) return 'N/A';
  return `${(size / 1024).toFixed(1)} KB`;
}

function renderDashboard(d) {
  if (window.WorkspaceUI?.updateCurrent) WorkspaceUI.updateCurrent();
  const currentCase = document.getElementById('home-current-case');
  if (currentCase) currentCase.textContent = `${d.file?.name || 'Báo cáo'} · ${d.playbook?.malware_name || 'Chưa phân loại'}`;
  document.getElementById('dashboard-empty').style.display = 'none';
  document.getElementById('dashboard').style.display = 'block';
  const t = d.threat, p = d.playbook, net = d.network, pr = d.processes;
  const lvl = t.threat_level;
  const riskScore = p?.severity_score?.score;
  renderInvestigation(d, riskScore);

  // Stats
  document.getElementById('stat-row').innerHTML = `
    <div class="stat-box stat-gauge">${buildThreatGauge(riskScore, lvl)}<div class="lbl">Điểm rủi ro</div></div>
    <div class="stat-box"><div class="val" style="color:var(--accent)">${t.mitre.length}</div><div class="lbl">Kỹ thuật MITRE</div></div>
    <div class="stat-box"><div class="val" style="color:var(--red)">${net.ips.length + net.domains.length}</div><div class="lbl">Chỉ báo mạng</div></div>
  `;

  // Threat card
  document.getElementById('card-threat').classList.add('card-glow');
  const bar_w = Math.round((lvl / 4) * 100);
  let ml_html = '';
  if (false && t.ml && t.ml.status === 'success') {
      const mlColor = t.ml.prediction === 'Malicious' ? 'var(--red)' : t.ml.prediction === 'Suspicious' ? 'var(--orange)' : 'var(--green)';
      ml_html = `<div style="margin-top:14px;padding:10px;border-radius:6px;background:var(--bg3);border:1px solid var(--border)">
        <div style="font-size:11px;color:var(--text2);margin-bottom:4px;font-weight:600">Đánh giá học máy</div>
        <div class="ml-row">
           <span style="font-size:14px;font-weight:600;color:${mlColor}">${t.ml.prediction}</span>
           <span style="font-size:13px;color:var(--text2)">Độ tin cậy: <b style="color:var(--text)">${t.ml.confidence}%</b></span>
        </div>
      </div>`;
  }
  const cache_html = d.cache?.hit ? `<div style="margin-top:12px;padding:10px;border-radius:6px;background:rgba(16,185,129,0.08);border:1px solid rgba(16,185,129,0.25);font-size:12px;color:var(--green)">
    Dùng lại kết quả đã phân tích: ${esc(d.cache.reason || '')}
  </div>` : '';

  document.getElementById('card-threat').innerHTML = `
    <div class="card-title">Đánh giá mối đe dọa</div>
    ${dataGapHtml(d)}
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:12px">
      <span class="badge ${severityClass(lvl)}">${esc(p.severity)}</span>
      <span style="font-size:22px;font-weight:700;color:${severityColor(lvl)}">${esc(t.verdict)}</span>
    </div>
    <div style="font-size:15px;font-weight:600;margin-bottom:4px">${esc(t.threat_name || 'Unknown Malware')}</div>
    <div style="margin-bottom:12px">${t.tags.map(g=>`<span style="background:var(--bg3);color:var(--accent);font-size:11px;padding:2px 8px;border-radius:4px;margin-right:4px">${esc(g)}</span>`).join('')}</div>
    <div class="threat-bar-wrap">
      <div style="display:flex;justify-content:space-between;font-size:12px;color:var(--text2);margin-bottom:4px"><span>Mức độ nguy hiểm</span><span>${lvl}/4</span></div>
      <div class="threat-bar"><div class="threat-bar-fill" style="width:${bar_w}%;background:${severityColor(lvl)}"></div></div>
    </div>
    ${ml_html}
    ${cache_html}
    <div style="margin-top:14px;font-size:13px;color:var(--text2)">
      ${esc(d.os_env)} &nbsp;|&nbsp; ${esc(d.duration)}s &nbsp;|&nbsp;
      <a href="${safeLink(d.analysis_url)}" target="_blank" style="color:var(--accent)">Xem trên Any.Run ↗</a>
    </div>`;

  // File card
  const f = d.file;
  document.getElementById('card-file').innerHTML = f ? `
    <div class="card-title">Thông tin tệp</div>
    <div style="font-size:16px;font-weight:600;margin-bottom:12px;word-break:break-all">${esc(f.name || 'N/A')}</div>
    <div style="font-size:13px;color:var(--text2);margin-bottom:8px">${esc(f.type || 'N/A')} &nbsp;|&nbsp; ${formatFileSize(f.size)}</div>
    <div style="margin-top:12px">
      <div style="font-size:11px;color:var(--text2);margin-bottom:3px">MD5</div>
      <div class="mono" style="font-size:11px;word-break:break-all">${renderHashValue(f.md5)}</div>
      <div style="font-size:11px;color:var(--text2);margin-top:8px;margin-bottom:3px">SHA1</div>
      <div class="mono" style="font-size:11px;word-break:break-all">${renderHashValue(f.sha1)}</div>
      <div style="font-size:11px;color:var(--text2);margin-top:8px;margin-bottom:3px">SHA256</div>
      <div class="mono" style="font-size:11px;word-break:break-all">${renderHashValue(f.sha256)}</div>
    </div>
    ${renderVirusTotalLink(f)}`
    : `<div class="card-title">Thông tin tệp</div><p style="color:var(--text2)">Không có thông tin file (phân tích URL).</p>`;

  // MITRE
  document.getElementById('card-mitre').innerHTML = `
    <div class="card-title">Kỹ thuật MITRE ATT&CK (${t.mitre.length})</div>
    <div class="mitre-grid">${t.mitre.map(m=>`
      <div class="mitre-chip">
        <div class="mid">${esc(m.id)}</div>
        <div class="mname">${esc(m.name)}</div>
        <div class="mtac">${esc(m.tactic)}</div>
      </div>`).join('')}</div>`;

  // Network
  document.getElementById('card-network').innerHTML = `
    <div class="card-title">Hoạt động mạng</div>
    <div class="tabs" role="tablist" aria-label="Loại chỉ báo mạng" style="margin-bottom:14px">
      <button type="button" class="tab active" role="tab" aria-selected="true" aria-controls="net-ips" onclick="netTab('ips',this)">IPs (${net.ips.length})</button>
      <button type="button" class="tab" role="tab" aria-selected="false" aria-controls="net-domains" onclick="netTab('domains',this)">Domains (${net.domains.length})</button>
      <button type="button" class="tab" role="tab" aria-selected="false" aria-controls="net-http" onclick="netTab('http',this)">HTTP (${net.http.length})</button>
    </div>
    <div id="net-ips">${foldedTags(net.ips, 'tag-ip', '', 8)}</div>
    <div id="net-domains" style="display:none">${foldedTags(net.domains, 'tag-domain', '', 8)}</div>
    <div id="net-http" style="display:none">
      ${net.http.length ? `<div class="table-wrap"><table><thead><tr><th>Method</th><th>URL</th><th>Status</th></tr></thead><tbody>
      ${net.http.map(h=>`<tr><td><span style="color:var(--accent);font-weight:600">${esc(h.method)}</span></td><td class="mono" style="word-break:break-all;max-width:400px">${esc(h.url)}</td><td>${esc(h.status)}</td></tr>`).join('')}
      </tbody></table></div>` : '<span style="color:var(--text2);font-size:13px">Không có HTTP</span>'}
    </div>`;

  // Process
  const inj = pr.injected.length;
  document.getElementById('card-process').innerHTML = `
    <div class="card-title">Hoạt động tiến trình</div>
    <div class="grid-3" style="margin-bottom:16px">
      <div class="stat-box"><div class="val" style="font-size:22px;color:var(--red)">${inj}</div><div class="lbl">Tiến trình bị inject</div></div>
      <div class="stat-box"><div class="val" style="font-size:22px;color:var(--orange)">${pr.dropped.length}</div><div class="lbl">Files dropped</div></div>
      <div class="stat-box"><div class="val" style="font-size:22px;color:var(--yellow)">${pr.registry.length}</div><div class="lbl">Registry keys</div></div>
    </div>
    ${pr.dropped.length ? `<div style="margin-top:8px"><div style="font-size:12px;color:var(--text2);margin-bottom:8px;font-weight:600">FILES DROPPED</div>
    ${pr.dropped.slice(0,8).map(f=>`<div class="proc-item malicious">${esc(f.name)}</div>`).join('')}
    ${pr.dropped.length>8?`<details class="fold"><summary>Xem ${pr.dropped.length-8} tệp còn lại</summary>${pr.dropped.slice(8).map(f=>`<div class="proc-item malicious">${esc(f.name)}</div>`).join('')}</details>`:''}</div>` : ''}
    ${pr.registry.length ? `<div style="margin-top:12px"><div style="font-size:12px;color:var(--text2);margin-bottom:8px;font-weight:600">REGISTRY KEYS</div>
    ${foldedTags(pr.registry, 'tag-file', 'overflow-wrap:anywhere', 8)}</div>` : ''}`;
  animateCards(document.getElementById('dashboard'));
}

function netTab(id, el) {
  ['ips','domains','http'].forEach(t => document.getElementById('net-'+t).style.display = 'none');
  document.getElementById('net-'+id).style.display = 'block';
  document.getElementById('net-'+id).style.flexWrap = 'wrap';
  el.parentElement.querySelectorAll('.tab').forEach(t => {
    const active = t === el;
    t.classList.toggle('active', active);
    t.setAttribute('aria-selected', String(active));
  });
}

function renderPlaybook(d) {
  renderResponsePlan(d);
}

function togglePhase(el) {
  const body = el.nextElementSibling;
  const icon = el.querySelector('svg');
  body.classList.toggle('open');
  icon.style.transform = body.classList.contains('open') ? '' : 'rotate(-90deg)';
}

// A long list shows its first entries; the rest stay one click away.
function dataGapHtml(data) {
  const gap = data.data_completeness;
  if (!gap?.missing?.length) return '';
  return `<details class="fold data-gap-warning"><summary>Thiếu ${gap.missing.length} nhóm dữ liệu nguồn</summary><p>${esc(gap.note || gap.missing.join(', '))}</p></details>`;
}

function foldedTags(values, cls, style, limit) {
  if (!values.length) return '<span style="color:var(--text2)">Không có</span>';
  const tag = v => `<button type="button" class="tag ${cls}" onclick="copyEncoded('${encodeURIComponent(String(v)).replace(/'/g, '%27')}')" title="${escAttr(String(v))}" aria-label="Sao chép ${escAttr(String(v))}"${style ? ` style="${style}"` : ''}>${esc(v)}</button>`;
  const rest = values.length > limit ? `<details class="fold"><summary>Xem ${values.length - limit} mục còn lại</summary><div class="tag-list">${values.slice(limit).map(tag).join('')}</div></details>` : '';
  return `<div class="tag-list">${values.slice(0, limit).map(tag).join('')}</div>${rest}`;
}

function renderIOCs(d) {
  const b = d.playbook.ioc_blocklist;
  const exclusions = d.response_exclusions || [];
  document.getElementById('ioc-content').innerHTML = `
    ${exclusions.length ? `<div class="card"><details><summary>Đích loại trừ (${exclusions.length})</summary>${exclusions.map(row => `<p style="margin-top:12px"><b>${esc(row.value)}</b><br>${esc(row.reason)}</p>`).join('')}</details></div>` : ''}
    <div class="ioc-summary" role="list">${[
      ['Địa chỉ IP', b.ip_addresses], ['Tên miền', b.domains], ['URL', b.urls],
      ['Mã băm tệp', b.file_hashes], ['Tên tệp', b.filenames],
    ].map(([label, list]) => `<div role="listitem" data-empty="${list.length ? 'no' : 'yes'}"><b>${list.length}</b><span>${label}</span></div>`).join('')}</div>
    <div class="grid-2">${[
      ['Địa chỉ IP', b.ip_addresses, 'tag-ip', '', 8],
      ['Tên miền', b.domains, 'tag-domain', '', 8],
      ['URL', b.urls, 'tag-url', 'word-break:break-all', 6],
      ['Mã băm tệp', b.file_hashes, 'tag-hash', 'word-break:break-all;font-size:10px', 6],
      ['Tên tệp', b.filenames, 'tag-file', '', 6],
    ].filter(row => row[1].length).map(([label, list, cls, style, n]) => `
      <div class="card"><div class="card-title">${label} <span class="count-chip">${list.length}</span></div>${foldedTags(list, cls, style, n)}</div>`).join('')}
    </div>
    <div class="card">
      <details class="fold"><summary>Lệnh chặn tham khảo (${b.ip_addresses.length + b.domains.length})</summary>
      <p>Đối chiếu đích và môi trường trước khi áp dụng.</p>
      <div class="code-block">${
        b.ip_addresses.map(ip=>`<span class="cmd-line">netsh advfirewall firewall add rule name="Block_${esc(ip)}" dir=out action=block remoteip=${esc(ip)}</span>`).join('\n')
        + (b.domains.length ? '\n\n<span class="cmd-comment"># Thêm vào C:\\Windows\\System32\\drivers\\etc\\hosts:</span>\n' +
          b.domains.map(d=>`<span class="cmd-line">0.0.0.0 ${esc(d)}</span>`).join('\n') : '')
      }</div></details>
    </div>`;
  animateCards(document.getElementById('ioc-content'));
}

function renderHistory(tasks) {
  if (!tasks.length) {
    document.getElementById('history-content').innerHTML = '<div class="card"><p style="color:var(--text2)">Không có task nào.</p></div>';
    return;
  }
  const rows = tasks.map(t => {
    const verdict = (t.verdict?.threatLevelText || 'unknown').toLowerCase();
    const cls = verdict.includes('malicious') ? 'verdict-malicious' : verdict.includes('suspicious') ? 'verdict-suspicious' : 'verdict-clean';
    return `<tr>
      <td class="mono" style="font-size:11px">${esc(t.uuid||'')}</td>
      <td>${esc(t.name||'N/A')}</td>
      <td class="${cls}">${esc(t.verdict?.threatLevelText||'unknown')}</td>
      <td style="color:var(--text2)">${esc((t.date||'').slice(0,10))}</td>
      <td><button class="btn btn-outline" style="padding:4px 12px;font-size:12px" onclick="analyzeFromHistory('${extractTaskUuid(t.uuid)}')">Phân tích</button></td>
    </tr>`;
  }).join('');
  document.getElementById('history-content').innerHTML = `
    <div class="card"><div class="table-wrap">
    <table><thead><tr><th>UUID</th><th>Tên</th><th>Verdict</th><th>Ngày</th><th></th></tr></thead>
    <tbody>${rows}</tbody></table></div></div>`;
}

function renderCombinedHistory(localItems, anyrunTasks, anyrunError = '') {
  let html = renderLocalHistory(localItems);
  const hasKey = !!(document.getElementById('hist-key')?.value.trim() || getKey());
  if (hasKey || anyrunTasks.length || anyrunError) {
    html += `<div class="card"><div class="card-title">Any.Run task history</div>`;
    if (anyrunError) {
      const forbidden = /403|quyền truy cập|permission|forbidden/i.test(anyrunError);
      html += forbidden
        ? `<div class="history-api-status">
            <b>API key đang hoạt động nhưng không có quyền đọc lịch sử Any.Run.</b>
            <span>Endpoint <code>GET /analysis</code> trả 403. Một số gói/API key chỉ cho lấy report theo Task UUID hoặc submit phân tích, nhưng không cho liệt kê toàn bộ history.</span>
            <button type="button" class="btn btn-outline" onclick="showPage('analyze',document.querySelector('[data-page=analyze]'));switchTab('tab-uuid')">Nhập Task UUID để phân tích</button>
          </div>`
        : `<div class="history-api-status"><b>Không tải được Any.Run history.</b><span>${esc(anyrunError)}</span></div>`;
    } else if (!anyrunTasks.length) {
      html += `<p style="color:var(--text2);font-size:13px;margin-bottom:10px">API key hợp lệ nhưng Any.Run không trả task nào trong history hiện tại.</p>`;
    }
    if (anyrunTasks.length) {
      html += renderAnyRunHistoryTable(anyrunTasks);
    }
    html += `</div>`;
  }
  document.getElementById('history-content').innerHTML = html;
}

function renderAnyRunHistoryTable(tasks) {
  const rows = tasks.map(t => {
    const verdictText = t.verdict?.threatLevelText || t.threatLevelText || t.verdict || 'unknown';
    const verdict = String(verdictText).toLowerCase();
    const cls = verdict.includes('malicious') ? 'verdict-malicious' : verdict.includes('suspicious') ? 'verdict-suspicious' : 'verdict-clean';
    const uuid = extractAnyRunTaskUuid(t);
    const name = t.name || t.filename || t.fileName || t.obj_name || 'N/A';
    const date = t.date || t.created || t.created_at || t.createTime || '';
    return `<tr>
      <td class="mono" style="font-size:11px">${esc(uuid)}</td>
      <td>${esc(name)}</td>
      <td class="${cls}">${esc(verdictText)}</td>
      <td style="color:var(--text2)">${esc(String(date).slice(0,10))}</td>
      <td>${uuid ? `<button class="btn btn-outline" style="padding:4px 12px;font-size:12px" onclick="analyzeFromHistory('${escAttr(uuid)}')">Phân tích</button>` : ''}</td>
    </tr>`;
  }).join('');
  return `<div class="table-wrap"><table><thead><tr><th>UUID</th><th>Tên</th><th>Verdict</th><th>Ngày</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function extractAnyRunTaskUuid(task = {}) {
  const direct = task.uuid || task.task_uuid || task.taskUuid || task.id || task.analysis_id || '';
  if (direct) return extractTaskUuid(direct);
  const haystack = [task.related, task.json, task.misp, task.html, task.url, task.analysis_url].filter(Boolean).join(' ');
  const match = haystack.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i);
  return match ? match[0] : '';
}

function renderLocalHistory(items) {
  if (!items.length) {
    return '<div class="card"><div class="card-title">Lịch sử cục bộ</div><p style="color:var(--text2)">Chưa có lần phân tích nào được lưu trong app.</p></div>';
  }
  const rows = items.map(t => {
    const cls = (t.threat_level || 0) >= 2 ? 'verdict-malicious' : (t.threat_level || 0) === 1 ? 'verdict-suspicious' : 'verdict-clean';
    return `<tr>
      <td>${esc(t.malware_name || 'Unknown')}${t.run_label ? ` <span class="case-pill">${esc(t.run_label)}</span>` : t.sample ? ' <span class="case-pill">Ca mẫu</span>' : t.archived ? ' <span class="case-pill">Bản local</span>' : ''}</td>
      <td>${esc(t.file_name || 'N/A')}</td>
      <td class="${cls}">${esc(t.verdict || 'unknown')}</td>
      <td style="color:var(--text2)">${esc((t.created_at || '').replace('T', ' '))}</td>
      <td><button class="btn btn-outline" style="padding:4px 12px;font-size:12px" onclick="analyzeLocalHistory('${encodeURIComponent(t.id).replace(/'/g, '%27')}')">Mở lại</button></td>
    </tr>`;
  }).join('');
  return `<div class="card">
    <div class="card-title">Lịch sử cục bộ (${items.length})</div>
    <div style="font-size:12px;color:var(--text2);margin-bottom:12px">Chỉ dùng lại kết quả khi toàn bộ dữ liệu đầu vào và cấu hình phân tích trùng khớp.</div>
    <div class="table-wrap"><table><thead><tr><th>Malware</th><th>File</th><th>Verdict</th><th>Thời gian</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
  </div>`;
}

async function analyzeLocalHistory(encodedId) {
  try {
    const r = await fetch('/api/history/local/' + encodedId);
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    renderAll(j.data);
    showDashboard();
    toast('Đã mở lại kết quả trong lịch sử');
  } catch(e) { toast(e.message, 'err'); }
}

async function analyzeFromHistory(uuid) {
  document.getElementById('task-uuid').value = uuid;
  showPage('analyze', document.querySelector('[data-page=analyze]'));
  switchTab('tab-uuid');
  await analyzeTask();
}

// ── Export ────────────────────────────────────────────────────────────────────
async function exportReport(fmt) {
  if (!G.data) return toast('Chưa có dữ liệu để xuất', 'err');
  try {
    const r = await fetch('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format: fmt, data: G.data })
    });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    if (j.download_url?.startsWith('/api/exports/')) {
      const link = document.createElement('a');
      link.href = j.download_url; link.download = ''; link.hidden = true;
      document.body.appendChild(link); link.click(); link.remove();
    }
    toast('Báo cáo đã sẵn sàng tải xuống');
  } catch (e) { toast(e.message, 'err'); }
}

function copyAllIOCs() {
  if (!G.data) return toast('Chưa có IOC', 'err');
  const b = G.data.playbook.ioc_blocklist;
  const txt = [
    '# IPs', ...b.ip_addresses,
    '# Domains', ...b.domains,
    '# Hashes', ...b.file_hashes,
  ].join('\n');
  navigator.clipboard.writeText(txt).then(() => toast('Đã copy tất cả IOC!'));
}

function copyText(txt) {
  const target = window.event?.currentTarget;
  navigator.clipboard.writeText(txt).then(() => {
    if (target?.classList) {
      target.classList.remove('copied');
      void target.offsetWidth;
      target.classList.add('copied');
      setTimeout(() => target.classList.remove('copied'), 900);
    }
    toast('Đã copy: ' + txt);
  });
}

function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

async function compareWithTriage(overview, dynamic, fromFile) {
  if (fromFile && !overview) return toast('Chọn file overview.json của Triage trước', 'err');
  const fd = new FormData();
  if (overview) fd.append('report_file', overview);
  if (dynamic) fd.append('dynamic_file', dynamic);
  toast('Đang phân tích báo cáo Triage và đối chiếu...');
  try {
    const r = await fetch(`/api/cases/${encodeURIComponent(G.data.case_id)}/compare/triage`, { method: 'POST', body: fd });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    G.data.sandbox_comparison = j.data.sandbox_comparison;
    renderEvidencePanel(G.data);
    toast('Đã đối chiếu với Triage');
  } catch (e) {
    toast(e.message, 'err');
  }
}

function renderSandboxComparison(data, root, add, fold) {
  if (!data.case_id) return;
  const section = add(root, 'section', undefined, 'card case-agent');
  add(section, 'h3', 'Đối chiếu đa nguồn sandbox');
  const cmp = data.sandbox_comparison;
  if (cmp) {
    const a = cmp.labels.a, b = cmp.labels.b;
    const relation = cmp.relation === 'same_file' ? 'cùng một tệp' : 'mẫu của nguồn này nằm trong lần chạy của nguồn kia';
    const mean = cmp.mean_jaccard == null ? '' : ` · đồng thuận trung bình ${Math.round(cmp.mean_jaccard * 100)}%`;
    add(section, 'p', `${a} và ${b} · ${relation}${mean}`);
    const table = add(section, 'table', undefined, 'compare-table');
    const head = add(add(table, 'thead'), 'tr');
    for (const title of ['Chiều đối chiếu', 'Cả hai', `Chỉ ${a}`, `Chỉ ${b}`, 'Jaccard']) add(head, 'th', title);
    const body = add(table, 'tbody');
    for (const d of cmp.dimensions) {
      const tr = add(body, 'tr');
      add(tr, 'td', d.title);
      for (const key of ['both', 'only_a', 'only_b']) {
        const td = add(tr, 'td');
        add(td, 'b', d.counts[key]);
        if (d[key].length) add(td, 'div', d[key].slice(0, 6).join(', ') + (d.counts[key] > 6 ? ' …' : ''), 'compare-items');
      }
      add(tr, 'td', d.jaccard == null ? '—' : d.jaccard.toFixed(2));
    }
    add(fold(section, 'Cách đọc bảng'), 'p', cmp.note);
  } else {
    add(section, 'p', 'Chưa đối chiếu với nguồn thứ hai.');
  }
  const viaApi = add(add(section, 'div', undefined, 'compare-controls'), 'button', 'Lấy từ Triage và đối chiếu', 'btn btn-outline');
  viaApi.type = 'button';
  viaApi.onclick = () => compareWithTriage(null, null, false);
  const controls = add(fold(section, 'Dùng tệp JSON đã tải về'), 'div', undefined, 'compare-controls');
  const pick = (label) => {
    const wrap = add(controls, 'label', label + ' ');
    const input = add(wrap, 'input');
    input.type = 'file';
    input.accept = '.json';
    return input;
  };
  const overview = pick('overview.json');
  const dynamic = pick('report_triage.json (tùy chọn)');
  const viaFile = add(controls, 'button', 'Đối chiếu từ file', 'btn btn-outline');
  viaFile.type = 'button';
  viaFile.onclick = () => compareWithTriage(overview.files[0], dynamic.files[0], true);
}

async function compareWithVirusTotal() {
  toast('Đang lấy báo cáo các sandbox trên VirusTotal và đối chiếu (có thể mất 1–2 phút)...');
  try {
    const r = await fetch(`/api/cases/${encodeURIComponent(G.data.case_id)}/compare/virustotal`, { method: 'POST' });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    G.data.multi_source = j.data.multi_source;
    renderEvidencePanel(G.data);
    toast(`Đã đối chiếu với ${j.data.multi_source.sources.length} sandbox`);
  } catch (e) {
    toast(e.message, 'err');
  }
}

function pctText(block) {
  if (!block || block.rate == null) return 'chưa đủ dữ liệu';
  const [low, high] = block.ci95;
  return `${(block.rate * 100).toFixed(1)}% (${block.hits}/${block.total}) · KTC95% ${Math.round(low * 100)}–${Math.round(high * 100)}%`;
}

function renderMultiSource(data, root, add, fold) {
  if (!data.case_id) return;
  const section = add(root, 'section', undefined, 'card case-agent');
  add(section, 'h3', 'Đối chiếu nhiều sandbox (VirusTotal)');
  const multi = data.multi_source;
  if (multi) {
    add(section, 'p', `${multi.project_source} so với ${multi.sources.length} sandbox độc lập chạy cùng mẫu: ${multi.sources.join(', ')}`);
    if (multi.relation && multi.relation !== 'same_file') {
      add(section, 'p', 'Lưu ý: VirusTotal chỉ có báo cáo cho một tệp con trong lần chạy của hồ sơ này (ví dụ một payload trong tệp nén), '
        + 'nên phạm vi hẹp hơn hồ sơ. Không dùng số liệu dưới đây làm độ chính xác chung.', 'compare-warning');
    }
    const tiles = add(section, 'div', undefined, 'multi-tiles');
    for (const [label, block, hint] of [
      ['Tỉ lệ được xác nhận', multi.overall.confirmed, 'Kết luận của dự án được ≥1 sandbox khác thấy'],
      [`Độ phủ so với đồng thuận ≥${multi.min_agree} sandbox`, multi.overall.recall, 'Mục nhiều sandbox cùng thấy mà dự án tìm ra'],
    ]) {
      const tile = add(tiles, 'div', undefined, 'multi-tile');
      add(tile, 'div', label, 'multi-tile-label');
      add(tile, 'div', block && block.rate != null ? `${(block.rate * 100).toFixed(1)}%` : '—', 'multi-tile-value');
      add(tile, 'div', block && block.rate != null
        ? `${block.hits}/${block.total} · KTC95% ${Math.round(block.ci95[0] * 100)}–${Math.round(block.ci95[1] * 100)}%`
        : 'chưa đủ dữ liệu', 'multi-tile-ci');
      add(tile, 'div', hint, 'multi-tile-hint');
    }
    const table = add(section, 'table', undefined, 'compare-table');
    const head = add(add(table, 'thead'), 'tr');
    for (const title of ['Chiều', 'Dự án', 'Được xác nhận', `Độ phủ (≥${multi.min_agree})`, 'Sandbox quan sát']) add(head, 'th', title);
    const body = add(table, 'tbody');
    for (const d of multi.dimensions) {
      const tr = add(body, 'tr');
      add(tr, 'td', d.title);
      add(tr, 'td', d.project);
      add(tr, 'td', pctText(d.confirmed));
      add(tr, 'td', pctText(d.recall));
      add(tr, 'td', d.observing_sources.length);
    }
    const matrixFold = fold(section, 'Jaccard từng cặp: dự án với từng sandbox');
    const matrix = add(matrixFold, 'table', undefined, 'compare-table multi-matrix');
    const mhead = add(add(matrix, 'thead'), 'tr');
    add(mhead, 'th', 'Chiều');
    for (const label of multi.sources) add(mhead, 'th', label.replace(/^VT · /, ''));
    const mbody = add(matrix, 'tbody');
    for (const d of multi.dimensions) {
      const tr = add(mbody, 'tr');
      add(tr, 'td', d.title);
      for (const label of multi.sources) {
        const value = (multi.jaccard[label] || {})[d.id];
        add(tr, 'td', value == null ? '—' : value.toFixed(2));
      }
    }
    const detail = fold(section, 'Chi tiết từng mục và sandbox đã thấy');
    for (const d of multi.dimensions) {
      if (!d.items.length) continue;
      add(detail, 'b', d.title);
      const list = add(detail, 'ul', undefined, 'multi-items');
      for (const item of d.items.slice(0, 12)) {
        add(list, 'li', `${item.in_project ? '✓ dự án' : '✗ dự án'} · ${item.seen_by.length} sandbox · ${item.value}`);
      }
    }
    add(fold(section, 'Cách đọc số liệu'), 'p', multi.note);
  } else {
    add(section, 'p', 'Chưa đối chiếu với các sandbox của VirusTotal.');
  }
  const button = add(add(section, 'div', undefined, 'compare-controls'), 'button', 'Lấy từ VirusTotal và đối chiếu', 'btn btn-outline');
  button.type = 'button';
  button.onclick = () => compareWithVirusTotal();
}

function renderEvidencePanel(data) {
  const root = document.getElementById('evidence-content');
  if (!root) return;
  root.replaceChildren();
  document.getElementById('review-content')?.replaceChildren();
  const add = (parent, tag, text, cls = '') => {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = String(text);
    if (cls) el.className = cls;
    parent.appendChild(el);
    return el;
  };
  // Secondary text lives behind a one-line summary so each card reads at a glance.
  const fold = (parent, title, open = false) => {
    const box = add(parent, 'details', undefined, 'fold');
    box.open = open;
    add(box, 'summary', title);
    return box;
  };
  const impact = data.impact_analysis;
  const codeBehaviors = data.static_analysis?.code_evidence?.behaviors || [];
  if (data.data_completeness?.missing?.length) {
    const warning = add(root, 'details', undefined, 'fold data-gap-warning');
    add(warning, 'summary', `Thiếu ${data.data_completeness.missing.length} nhóm dữ liệu nguồn`);
    add(warning, 'p', data.data_completeness.note);
  }
  if (typeof renderDeepAnalysis === 'function') renderDeepAnalysis(data, root);
  if (impact) {
    const section = add(root, 'section', undefined, 'card case-agent');
    add(section, 'h3', 'Tác động và thiệt hại');
    if (!impact.categories.length) add(section, 'p', impact.summary);
    const staticSample = data.static_analysis;
    if (codeBehaviors.length) {
      add(section, 'p', staticSample.hash_match
        ? `Đoạn mã lấy từ ${staticSample.filename}; hash của tệp có trong hồ sơ này.`
        : `Cảnh báo: đoạn mã lấy từ ${staticSample.filename}, tệp có hash không nằm trong hồ sơ này.`,
        staticSample.hash_match ? 'asm-source' : 'asm-source warn');
    }
    const sevText = {critical:'Nghiêm trọng',high:'Cao',medium:'Trung bình',low:'Thấp',info:'Thông tin'};
    impact.categories.forEach((c, index) => {
      // Only the most severe group starts open; the rest are one line each until asked for.
      const box = add(section, 'details', undefined, 'action-card');
      box.open = index === 0;
      add(box, 'summary', `${c.title} · ${sevText[c.severity] || c.severity}`);
      const facts = add(box, 'ul');
      for (const f of c.facts.slice(0, 4)) add(facts, 'li', f);
      if (c.facts.length > 4) {
        const rest = add(fold(box, `Xem thêm ${c.facts.length - 4} dữ kiện`), 'ul');
        for (const f of c.facts.slice(4)) add(rest, 'li', f);
      }
      const advice = fold(box, 'Ảnh hưởng và hướng xử lý');
      add(advice, 'p', `Ảnh hưởng: ${c.impact}`);
      add(advice, 'p', `Hướng xử lý: ${c.response_hint}`);
      add(advice, 'p', `Bằng chứng: ${c.evidence_ids.length} mục, xem ở danh sách chỉ báo bên dưới.`);
      const sites = (codeBehaviors.find(b => b.id === c.id)?.call_sites || []).slice(0, 2);
      if (sites.length) {
        const code = fold(box, `Mã lệnh tương ứng (${sites.length})`, index === 0);
        for (const site of sites) {
          add(code, 'p', `Mã tương ứng trong mẫu (Ghidra, phân tích tĩnh): ${site.library || '?'}::${site.api} gọi tại ${site.address} trong hàm ${site.function || '?'}`, 'asm-caption');
          add(code, 'pre', site.listing, 'code-block asm-listing');
        }
      }
    });
    if ((impact.limitations || []).length) {
      const limits = fold(section, 'Giới hạn của dữ liệu sandbox');
      for (const note of impact.limitations) add(limits, 'p', note);
    }
  }
  renderSandboxComparison(data, root, add, fold);
  renderMultiSource(data, root, add, fold);
  const caseAgent = data.case_agent;
  if (caseAgent) {
    const section = add(root, 'section', undefined, 'card case-agent');
    add(section, 'h3', 'Agent điều tra hồ sơ');
    add(section, 'span', caseAgent.mode === 'llm' ? `AI · ${caseAgent.model}` : caseAgent.mode === 'fallback' ? 'AI chưa hoàn tất · Dùng quy tắc' : 'Theo quy tắc (chưa bật AI)', 'analysis-badge');
    const a = caseAgent.assessment;
    const sevLabel = {unknown:'Chưa xác định',low:'Thấp',medium:'Trung bình',high:'Cao',critical:'Nghiêm trọng'};
    const assessment = fold(section, `Nhận định · Ảnh hưởng ${sevLabel[a.impact.severity] || a.impact.severity}`);
    add(assessment, 'p', a.summary);
    add(assessment, 'p', a.impact.summary);
    const severityNote = agentSeverityNote(a.impact, sevLabel);
    if (severityNote) add(assessment, 'p', severityNote, 'agent-severity-anchor');
    if (a.network_data_note) add(assessment, 'p', a.network_data_note, 'agent-warning');
    const sourceAlerts = a.network_alerts || [];
    if (sourceAlerts.length) {
      const alerts = fold(section, `Cảnh báo mạng theo nguồn (${sourceAlerts.length})`);
      add(alerts, 'p', 'Đối chiếu cảnh báo với tiến trình và nhật ký trước khi xác định vai trò đích mạng.');
      const rows = add(alerts, 'ul');
      for (const row of sourceAlerts.slice(0, 50)) {
        const process = row.process + (row.pid == null ? '' : ` (PID ${row.pid})`);
        add(rows, 'li', [row.message, row.class, process, row.evidence_id, row.source_path].filter(Boolean).join(' · '));
      }
      if (sourceAlerts.length > 50) add(alerts, 'p', 'Bản xuất chứa toàn bộ cảnh báo.');
    }
    // What the validator corrected stays one click away, with the count on the summary line.
    const fixes = a.mitre_corrections || [];
    const notes = [...(caseAgent.warnings || [])];
    if (fixes.length) notes.push(`Bộ kiểm tra đã chỉnh ${fixes.length} mã ATT&CK theo danh mục: ` + fixes.map(f => `${f.from} → ${f.to || 'bỏ'} (${f.reason})`).join('; '));
    const added = a.mitre_added_from_rules || [];
    if (added.length) notes.push(`Giữ ${added.length} kỹ thuật ATT&CK bộ luật đã gắn evidence mà agent không nhắc tới: ` + added.map(x => x.technique_id).join(', ') + '.');
    const droppedMitre = a.mitre_dropped || [];
    if (droppedMitre.length) notes.push(`Agent bỏ ${droppedMitre.length} kỹ thuật của bộ luật: ` + droppedMitre.map(x => `${x.technique_id} (${x.reason})`).join('; '));
    if (a.narrative_dropped) notes.push(`Đã bỏ ${a.narrative_dropped} câu diễn biến thiếu dẫn chứng hoặc vượt phạm vi dữ liệu.`);
    if (a.citations_dropped) notes.push(`Đã lược ${a.citations_dropped} mã evidence agent dẫn nhưng chưa đọc; mỗi nhận định vẫn giữ ít nhất một nguồn đã đọc.`);
    if (notes.length) {
      const checks = fold(section, `Ghi chú kiểm chứng (${notes.length})`);
      for (const note of notes) add(checks, 'p', note, 'agent-warning');
    }
    const stages = add(fold(section, `Chuỗi hành vi (${a.behavior_chain.length} giai đoạn)`), 'ol');
    for (const s of a.behavior_chain) {
      const status = s.assessment_status === 'reported' ? 'nguồn báo cáo' : 'giả thuyết';
      add(stages, 'li', `${s.stage}${s.mitre.length ? ' · ' + s.mitre.join(', ') : ''} (${status}): ${s.summary} [${s.evidence_ids.length} evidence]`);
    }
    if (a.open_questions.length) {
      const qs = add(fold(section, `Cần xác minh trên hệ thống thật (${a.open_questions.length})`), 'ul');
      for (const q of a.open_questions) add(qs, 'li', q);
    }
    const trace = add(section, 'details');
    add(trace, 'summary', `Các bước Agent đã thực hiện (${caseAgent.tool_trace.length}/${caseAgent.max_steps}) · đã đọc ${caseAgent.evidence_read.length} evidence`);
    const steps = add(trace, 'ol', undefined, 'agent-trace');
    for (const t of caseAgent.tool_trace) {
      const args = t.args && Object.keys(t.args).length ? ' ' + JSON.stringify(t.args) : '';
      add(steps, 'li', `${t.tool}${args} → ${t.status}${t.reason ? ': ' + t.reason : ''}`);
    }
    if (!caseAgent.tool_trace.length) add(trace, 'p', 'Chế độ quy tắc không gọi công cụ. Đặt AGENT_PROVIDER để Agent tự điều tra.');
  }
  const profiles = Object.values(data.network_profiles || {});
  const netRoleLabels = {config_c2:'C2 trong cấu hình mã độc',known_c2:'C2 (threat intel)',suspected_c2:'Nghi C2 (mã độc kết nối thẳng IP)',malware_distribution:'Phát tán mã độc',smb_propagation:'Quét/lây lan SMB',payload_download:'Tải payload',malicious_reported:'ANY.RUN: độc hại',unverified_destination:'Chưa xếp loại',dns_only:'Chỉ phân giải DNS',kill_switch:'Kill-switch (không chặn)',benign_infrastructure:'Hạ tầng hợp lệ (whitelisted)',local_network:'Mạng nội bộ sandbox'};
  if (profiles.length) {
    const net = add(root, 'section', undefined, 'card case-agent');
    add(net, 'h3', 'Phân tích đích mạng');
    const counts = {};
    for (const p of profiles) counts[p.role] = (counts[p.role] || 0) + 1;
    add(net, 'p', Object.entries(counts).map(([r, n]) => `${netRoleLabels[r] || r}: ${n}`).join(' · '));
    const ti = data.threat_intel_status;
    const notable = profiles.filter(p => !['benign_infrastructure', 'local_network'].includes(p.role));
    if (!notable.length) add(net, 'p', 'Không có đích mạng đáng ngờ; không đưa đích nào vào danh sách chặn.');
    if (ti) add(fold(net, ti.enabled ? `Đã tra threat intel cho ${ti.looked_up} đích` : 'Chưa tra threat intel'), 'p', ti.enabled ? `Nguồn ThreatFox/URLhaus${ti.errors ? `, ${ti.errors} lỗi` : ''}. ${ti.note}` : 'Chưa cấu hình key abuse.ch hoặc đây là dữ liệu mẫu.');
    for (const p of notable) {
      const item = add(net, 'details', undefined, 'action-card');
      add(item, 'summary', `${p.value} · ${netRoleLabels[p.role] || p.role}`);
      add(item, 'p', p.summary);
      add(item, 'p', `Ảnh hưởng: ${p.impact}`);
      add(item, 'p', `Cần xác minh: ${p.verify}`);
      for (const hit of (p.threat_intel || []).filter(i => i.found)) {
        const line = add(item, 'p', `${hit.source}: ${[hit.malware, hit.threat_type].filter(Boolean).join(' · ')} `);
        if (hit.reference && safeLink(hit.reference) !== '#') {
          const a = add(line, 'a', 'Xem bản ghi ↗'); a.href = safeLink(hit.reference); a.target = '_blank'; a.rel = 'noopener noreferrer';
        }
      }
    }
  }
  const card = add(root, 'section', undefined, 'card');
  add(card, 'h3', 'Chỉ báo & bằng chứng');
  const agent = data.agent_analysis;
  if (!agent) { add(card, 'p', 'Phân tích lại để cập nhật bằng chứng.'); return; }
  add(card, 'span', agent.mode === 'llm' ? 'AI đã phân tích' : agent.mode === 'partial' ? 'AI đã phân tích một phần · Phần còn lại theo quy tắc' : agent.mode === 'fallback' ? 'AI chưa hoàn tất · Cần xem xét' : 'Phân tích cơ bản', 'analysis-badge');
  const bundle = data.evidence_bundle;
  const evidence = new Map(bundle.evidence.map(e => [e.id, e]));
  const values = new Map(bundle.observables.map(o => [o.id, o]));
  const filter = add(card, 'input');
  filter.type = 'search'; filter.placeholder = 'Tìm theo IOC, loại hoặc vai trò';
  filter.setAttribute('aria-label', filter.placeholder);
  const count = add(card, 'p', '');
  const list = add(card, 'div');
  let visibleCount = 8;
  const more = add(card, 'button', 'Xem thêm chỉ báo', 'btn btn-outline');
  more.type = 'button';
  more.addEventListener('click', () => { visibleCount += 8; renderFindings(); });
  const roleLabels = {network_destination:'Đích mạng',sample_fingerprint:'Dấu vân tay file',file_artifact:'Tệp tin',process_artifact:'Tiến trình',registry_artifact:'Registry',autorun_candidate:'Vị trí tự khởi động',synchronization_artifact:'Đối tượng đồng bộ',protective_service:'Kill-switch · Không chặn',unclassified:'Chưa phân loại'};
  function renderFindings() {
    list.replaceChildren();
    const term = filter.value.toLocaleLowerCase();
    const rows = agent.findings.filter(f => JSON.stringify([values.get(f.ioc_id), f.role, roleLabels[f.role]]).toLocaleLowerCase().includes(term));
    count.textContent = `${rows.length} chỉ báo${rows.length > visibleCount ? ` · Đang hiện ${visibleCount}` : ''}`;
    more.hidden = rows.length <= visibleCount;
    for (const f of rows.slice(0, visibleCount)) {
      const item = values.get(f.ioc_id) || {};
      const details = add(list, 'details', undefined, 'action-card');
      add(details, 'summary', `${item.value} · ${f.network_role ? netRoleLabels[f.network_role] || f.network_role : roleLabels[f.role] || 'Chưa phân loại'}`);
      add(details, 'p', f.explanation);
      if (f.purpose) add(details, 'p', `Mục đích: ${f.purpose}`);
      add(details, 'p', `Mức nguy cơ: ${{unknown:'Chưa xác định',low:'Thấp',medium:'Trung bình',high:'Cao',critical:'Nghiêm trọng'}[f.severity] || 'Chưa xác định'}`);
      add(details, 'p', `Ảnh hưởng: ${f.potential_impact}`);
      add(details, 'p', `Cần xác minh: ${f.verification_needed}`);
      for (const id of f.evidence_ids) {
        const e = evidence.get(id);
        if (!e) continue;
        const source = add(details, 'details', undefined, 'evidence-source');
        add(source, 'summary', `Bằng chứng ${id.slice(3, 11)}`);
        add(source, 'p', `${e.source_id}${e.source_path}`);
        add(source, 'pre', e.value);
        add(source, 'p', `SHA256: ${e.source_sha256}`);
        if (e.source_lines) add(source, 'p', `Dòng: ${e.source_lines.join(', ')}`);
      }
    }
  }
  filter.addEventListener('input', () => { visibleCount = 8; renderFindings(); });
  renderFindings();
  const chain = add(card, 'details');
  add(chain, 'summary', `Quan hệ hành vi (${data.behavior_chain.relations.length}) và MITRE (${data.mitre_mappings.length})`);
  add(chain, 'p', data.behavior_chain.limitations.join(' '));
  // Real reports can hold hundreds of process→artifact links; show the first ones and say how many exist.
  for (const edge of data.behavior_chain.relations.slice(0, 200)) add(chain, 'p', `${edge.source} → ${edge.target}: ${edge.relation}${edge.assessment_status === 'inferred' ? ' (suy luận)' : ''}`);
  if (data.behavior_chain.relations.length > 200) add(chain, 'p', `… và ${data.behavior_chain.relations.length - 200} quan hệ khác (có đủ trong JSON xuất ra).`);
  for (const mapping of data.mitre_mappings) add(chain, 'p', `${mapping.technique_id}: ${mapping.reason} [${mapping.evidence_ids.join(', ')}]`);
  const reviewRoot = document.getElementById('review-content') || root;
  reviewRoot.replaceChildren();
  const review = add(reviewRoot, 'section', undefined, 'card');
  add(review, 'h3', 'Quyết định xem xét');
  add(review, 'p', 'Duyệt không có nghĩa là công việc đã được thực hiện.');
  const select = add(review, 'select'); select.setAttribute('aria-label', 'Chọn khuyến nghị');
  for (const action of data.playbook.actions) {
    const statusLabel = {pending:'Chờ xem xét',approved:'Đã duyệt',rejected:'Từ chối',changes_requested:'Cần bổ sung'}[action.status] || action.status;
    const option = add(select, 'option', `${action.title} — ${statusLabel}${action.blocked ? ' (thiếu bằng chứng)' : ''}`);
    option.value = action.id;
  }
  const info = add(review, 'details');
  const showAction = () => {
    const a = data.playbook.actions.find(x => x.id === select.value);
    info.replaceChildren();
    if (a) { add(info, 'summary', `Bằng chứng & điều kiện (${(a.evidence_ids || []).length})`); add(info, 'p', `${(a.preconditions || []).join(' ')} ${(a.risks || []).join(' ')}`); add(info, 'p', (a.evidence_ids || []).join(', ')); }
  };
  select.addEventListener('change', showAction); showAction();
  const reviewer = add(review, 'input'); reviewer.placeholder = 'Tên người xem xét'; reviewer.maxLength = 120;
  reviewer.setAttribute('aria-label', reviewer.placeholder);
  const reason = add(review, 'textarea'); reason.placeholder = 'Lý do quyết định và điều kiện cần bổ sung'; reason.maxLength = 2000;
  reason.setAttribute('aria-label', reason.placeholder);
  const status = add(review, 'p', ''); status.setAttribute('role', 'status');
  const buttons = [];
  for (const [decision, label] of [['approved', 'Duyệt khuyến nghị'], ['rejected', 'Từ chối'], ['changes_requested', 'Yêu cầu bổ sung']]) {
    const button = add(review, 'button', label, 'btn btn-outline'); button.type = 'button'; buttons.push(button);
    button.addEventListener('click', async () => {
      if (!reviewer.value.trim() || !reason.value.trim()) { status.textContent = 'Nhập tên và lý do trước khi gửi.'; return; }
      buttons.forEach(b => b.disabled = true);
      try {
        const r = await fetch(`/api/cases/${encodeURIComponent(data.case_id)}/review`, {
          method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
            action_id: select.value, decision, reviewer: reviewer.value, reason: reason.value,
            expected_revision: data.review_revision || 0
          })
        });
        const j = await r.json();
        if (!r.ok || !j.ok) {
          if (r.status === 409) {
            const fresh = await fetch(`/api/cases/${encodeURIComponent(data.case_id)}`).then(x => x.json());
            if (fresh.ok) renderAll(fresh.data, {silent: true});
          }
          throw new Error(j.error || 'Không lưu được quyết định');
        }
        renderAll(j.data, {silent: true}); toast('Đã lưu quyết định xem xét');
      } catch (e) { status.textContent = e.message; toast(e.message, 'err'); }
      finally { buttons.forEach(b => b.disabled = false); }
    });
  }
  const history = add(review, 'details'); add(history, 'summary', `Lịch sử xem xét (${(data.review_history || []).length})`);
  for (const e of data.review_history || []) add(history, 'p', `${e.created_at} · ${e.reviewer} · ${e.action_id}: ${e.decision} — ${e.reason}`);
}

function copyEncoded(value) { copyText(decodeURIComponent(value)); }
function productDescription(value) { return String(value || '').replace(/^Khuyến nghị có điều kiện, cần analyst đối chiếu evidence trước khi áp dụng\.\s*/, ''); }
function safeLink(value) {
  try { const u = new URL(String(value)); return ['http:', 'https:'].includes(u.protocol) ? escAttr(u.href) : '#'; }
  catch (_) { return '#'; }
}

function escAttr(s) {
  return esc(s).replace(/'/g, '&#39;').replace(/"/g, '&quot;');
}

// Plain text (rendered with textContent): the rules' impact level the agent is anchored to, and why it moved.
function agentSeverityNote(impact, labels) {
  const scale = ['low', 'medium', 'high', 'critical'];
  const rule = impact?.rule_severity, own = impact?.severity;
  if (!scale.includes(rule)) return '';
  const head = `Mức theo bộ luật: ${labels[rule] || rule}`;
  if (own === rule) return `${head} · Agent giữ nguyên mức này.`;
  const up = scale.indexOf(own) > scale.indexOf(rule);
  return `${head} · Agent ${up ? 'nâng 1 bậc lên' : 'hạ 1 bậc xuống'} ${labels[own] || own}: ${impact.severity_reason || ''}`;
}

function renderAIProactive(d) {
  if (typeof updateChatCase === 'function') updateChatCase(d);
  if (typeof updateGuide === 'function') updateGuide();
}

function formatAssistantAnswer(value) {
  const inline = text => esc(text).replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/`([^`]+)`/g, '<code>$1</code>');
  const result = []; let code = null;
  for (const line of String(value).split('\n')) {
    if (line.trim().startsWith('```')) {
      if (code !== null) { result.push(`<pre><code>${esc(code.join('\n'))}</code></pre>`); code = null; }
      else code = [];
    } else if (code !== null) code.push(line);
    else if (/^#{1,4}\s/.test(line)) result.push(`<h4>${inline(line.replace(/^#{1,4}\s+/, ''))}</h4>`);
    else if (/^\s*[-*]\s/.test(line)) result.push(`<div class="ai-list-row">• ${inline(line.replace(/^\s*[-*]\s+/, ''))}</div>`);
    else if (line.trim()) result.push(`<p>${inline(line)}</p>`);
  }
  if (code !== null) result.push(`<pre><code>${esc(code.join('\n'))}</code></pre>`);
  return result.join('');
}

function setAIControlsRunning(isRunning) {
  const stopBtn = document.getElementById('ai-stop-btn');
  if (stopBtn) stopBtn.disabled = !isRunning;
}

function stopAI(showToast = true) {
  if (!G.aiController) return;
  G.aiController.abort();
  G.aiController = null;
  setAIControlsRunning(false);
  if (showToast) toast('Đã dừng AI');
}

async function askAI(question = '') {
  const questionText=(question || document.getElementById('ai-question').value || '').trim();
  const hasHash=/(?:^|[^a-z0-9])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-z0-9])/i.test(questionText);
  if (!G.data && !hasHash) return toast('Mở hồ sơ hoặc nhập SHA256, SHA1 hay MD5 để tra cứu.', 'err');
  stopAI(false);
  const requestId = ++G.aiRequestId;
  const controller = new AbortController();
  G.aiController = controller;
  setAIControlsRunning(true);

  const input = document.getElementById('ai-question');
  const q = (question || input.value || '').trim();
  if (!q) { setAIControlsRunning(false); return; }
  appendChatQuestion(q);
  const answerEl = document.getElementById('ai-answer');
  let streamedAnswer = '';
  let meta = { mode: 'local_fallback', model: '' };
  answerEl.innerHTML = '<div class="ai-bubble"><span class="typing-dots"><span></span><span></span><span></span></span>AI đang phân tích dữ liệu sự cố...</div>';

  const modeLabel = {
    hash_lookup: 'Tra cứu mã băm',
    deepseek: 'DeepSeek',
    openai: 'OpenAI',
    ollama: 'AI trên máy · Ollama',
    local: 'Hỗ trợ theo quy tắc',
    fast_local: 'Hỗ trợ theo quy tắc',
    ollama_fallback: 'Mô hình chưa trả lời · Hỗ trợ theo quy tắc',
    guardrail: 'Scope guardrail',
    local_fallback: 'Hỗ trợ theo quy tắc'
  };

  const renderAnswer = (meta, answer, latencyMs) => {
    if (G.aiRequestId !== requestId) return;
    const label = modeLabel[meta.mode] || 'Local assistant';
    const warningHtml = meta.warning ? `<div class="ai-warning">${esc(meta.warning)}</div>` : '';
    const sources=(Array.isArray(meta.sources)?meta.sources:[]).slice(0,3).filter(url=>typeof url==='string' && safeLink(url)!=='#');
    const sourceHtml=sources.map(url=>`<p><a href="${safeLink(url)}" target="_blank" rel="noopener noreferrer">Xem bản ghi nguồn ↗</a></p>`).join('');
    const lookupHash=meta.lookup_hash||meta.lookup?.hash||'';
    const hashHtml=meta.mode==='hash_lookup' && /^[a-f0-9]{32,64}$/i.test(lookupHash)?`<p style="overflow-wrap:anywhere;font-size:12px">Mã băm tra cứu: ${esc(lookupHash)}</p>`:'';
    answerEl.innerHTML = `<div class="ai-mode">${label}${latencyMs === undefined ? ' · Đang trả lời' : ''}</div>${hashHtml}${warningHtml}<div class="ai-bubble ai-prose">${formatAssistantAnswer(answer || 'Đang chuẩn bị câu trả lời...')}</div>${sourceHtml}`;
    answerEl.dataset.answer = answer;
    const messages=document.getElementById('chat-messages');
    messages.scrollTop=messages.scrollHeight;
  };

  const fallbackJson = async () => {
    const r = await fetch('/api/ai/remediation', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: q, data: G.data, history: chatConversation() }),
      signal: controller.signal
    });
    const j = await r.json();
    if (!j.ok) throw new Error(j.error);
    renderAnswer(j, j.answer || '', j.latency_ms);
  };

  try {
    const r = await fetch('/api/ai/remediation/stream', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: q, data: G.data, history: chatConversation() }),
      signal: controller.signal
    });
    if (!r.ok) {
      let message = `HTTP ${r.status}`;
      try {
        const j = await r.json();
        message = j.error || message;
      } catch (_) {}
      throw new Error(message);
    }
    if (!r.body || !window.TextDecoder) {
      await fallbackJson();
      return;
    }

    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    const handleLine = (line) => {
      if (G.aiRequestId !== requestId) return;
      if (!line.trim()) return;
      const event = JSON.parse(line);
      if (!event.ok) throw new Error(event.error || 'AI stream error');
      if (event.event === 'meta') {
        meta = { ...meta, ...event };
        renderAnswer(meta, streamedAnswer, undefined);
      } else if (event.event === 'delta') {
        streamedAnswer += event.text || '';
        renderAnswer(meta, streamedAnswer, undefined);
      } else if (event.event === 'done') {
        renderAnswer(meta, streamedAnswer, event.latency_ms);
      } else if (event.event === 'error') {
        throw new Error(event.error || 'AI stream error');
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop();
      lines.forEach(handleLine);
    }
    buffer += decoder.decode();
    if (buffer.trim()) handleLine(buffer);
  } catch(e) {
    if (e.name === 'AbortError') {
      renderAnswer(meta, streamedAnswer + (streamedAnswer ? '\n\n' : '') + '[Đã dừng theo yêu cầu]', undefined);
      return;
    }
    try {
      await fallbackJson();
    } catch (fallbackError) {
      if (fallbackError.name === 'AbortError') {
        renderAnswer(meta, streamedAnswer + (streamedAnswer ? '\n\n' : '') + '[Đã dừng theo yêu cầu]', undefined);
        return;
      }
      if (G.aiRequestId !== requestId) return;
      answerEl.innerHTML = `<span style="color:var(--red)">${esc(fallbackError.message || e.message)}</span>`;
      toast(fallbackError.message || e.message, 'err');
    }
  } finally {
    if (G.aiRequestId === requestId) {
      G.aiController = null;
      setAIControlsRunning(false);
    }
  }
}
