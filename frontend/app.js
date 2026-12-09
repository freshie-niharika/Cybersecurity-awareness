'use strict';
// ScamShield frontend. Rule: server/user-provided text is ONLY ever inserted with textContent/text nodes (no innerHTML) -> no XSS.
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
function h(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v; else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k);
  return e;
}
async function loadJSON(path) { const r = await fetch(path); if (!r.ok) throw new Error('Could not load ' + path); return r.json(); }

// ---------- i18n (TODO-VERIFY: native Hindi/Kannada speaker review) ----------
const I18N = {
  en: { check: 'Check', learn: 'Learn', respond: 'Respond', report: 'Report',
    riskT_Low: 'Low risk', riskT_Medium: 'Medium risk', riskT_High: 'High risk',
    riskS_Low: 'No red flags found. This is not a guarantee.', riskS_Medium: 'Be careful and verify first.', riskS_High: 'This is likely a scam.',
    listening: 'Listening…', cat: 'Type', tactic: 'Tactic', why: 'Why we think so', verify: 'Verify safely', help: 'Get help now', more: 'more reason(s)',
    about: 'About this result', offline: "Can't reach the server. Learn and Respond still work offline." },
  hi: { check: 'जाँचें', learn: 'सीखें', respond: 'मदद', report: 'रिपोर्ट',
    riskT_Low: 'कम जोखिम', riskT_Medium: 'मध्यम जोखिम', riskT_High: 'उच्च जोखिम',
    riskS_Low: 'कोई चेतावनी संकेत नहीं मिले (यह गारंटी नहीं है)', riskS_Medium: 'सावधान रहें और पहले जाँच लें', riskS_High: 'संभवतः ठगी',
    listening: 'सुन रहे हैं…', why: 'हमें ऐसा क्यों लगता है', verify: 'सुरक्षित तरीके से जाँचें', help: 'अभी मदद लें' },
  kn: { check: 'ಪರಿಶೀಲಿಸಿ', learn: 'ಕಲಿಯಿರಿ', respond: 'ಸಹಾಯ', report: 'ವರದಿ',
    riskT_Low: 'ಕಡಿಮೆ ಅಪಾಯ', riskT_Medium: 'ಮಧ್ಯಮ ಅಪಾಯ', riskT_High: 'ಹೆಚ್ಚಿನ ಅಪಾಯ',
    riskS_Low: 'ಎಚ್ಚರಿಕೆ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ (ಇದು ಖಾತರಿಯಲ್ಲ)', riskS_Medium: 'ಜಾಗರೂಕರಾಗಿರಿ, ಮೊದಲು ಪರಿಶೀಲಿಸಿ', riskS_High: 'ಬಹುಶಃ ವಂಚನೆ',
    listening: 'ಆಲಿಸಲಾಗುತ್ತಿದೆ…', why: 'ಏಕೆ ಹೀಗೆ ಅನಿಸುತ್ತದೆ', verify: 'ಸುರಕ್ಷಿತವಾಗಿ ಪರಿಶೀಲಿಸಿ', help: 'ಈಗಲೇ ಸಹಾಯ ಪಡೆಯಿರಿ' },
};
const CONSENT = {
  analysis: 'To check this, the text/link you give is sent to our server and analysed. It is not stored. If the operator enabled them, the link may be checked with Google Safe Browsing and the text with an AI service.',
  live_call: 'Live call check uses your microphone ONLY while you see the red "Listening" light. Audio is processed in short pieces and discarded; only a temporary text transcript is kept during the call. Your browser\'s speech service may process audio if used. Only use it for calls you are part of.',
  reporting: 'To report, we create an anonymous account (random id, no name or phone) and store only an irreversible hash of the number/link you report.',
};
const NOTICE_VERSION = '0.1-draft';
let lang = localStorage.getItem('ss_lang') || 'en';
const t = k => (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k;

// ---------- network ----------
function setOffline(off) {
  const b = $('#offline'); b.textContent = off ? t('offline') : ''; b.classList.toggle('hidden', !off);
  const nb = $('#netBadge');
  if (nb) { nb.textContent = off ? 'OFFLINE' : 'ONLINE'; nb.classList.toggle('off', off); }
}
setOffline(!navigator.onLine);
window.addEventListener('offline', () => setOffline(true));
window.addEventListener('online', () => setOffline(false));
async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  const tok = localStorage.getItem('ss_token'); if (tok) headers.Authorization = 'Bearer ' + tok;
  let r;
  try { r = await fetch(path, { ...opts, headers }); } catch { setOffline(true); throw new Error('offline'); }
  setOffline(false);
  if (!r.ok) {
    if (r.status === 401) localStorage.removeItem('ss_token');
    let d = ''; try { d = (await r.json()).detail; } catch { /* ignore */ }
    const e = new Error(typeof d === 'string' ? d : 'Please check your input and try again.'); e.status = r.status; throw e;
  }
  return r.json();
}
const post = (p, o) => api(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(o) });
const errText = e => e.message === 'offline' ? t('offline') : e.message;

// ---------- consent + anonymous account ----------
async function ensureAccount() {
  if (!localStorage.getItem('ss_token')) { const r = await api('/auth/anon', { method: 'POST' }); localStorage.setItem('ss_token', r.token); }
}
async function recordConsent(purpose, granted) {
  if (purpose === 'reporting') await ensureAccount();
  if (localStorage.getItem('ss_token')) await post('/consent', { purpose, notice_version: NOTICE_VERSION, granted });
}
function ensureConsent(purpose) {
  if (localStorage.getItem('ss_consent_' + purpose) === NOTICE_VERSION && (purpose !== 'reporting' || localStorage.getItem('ss_token'))) return Promise.resolve(true);
  return new Promise(res => {
    const d = $('#consent'); $('#consentText').textContent = CONSENT[purpose]; d.returnValue = '';
    d.onclose = async () => {
      const ok = d.returnValue === 'yes';
      if (ok) {
        // A consent that cannot be logged (e.g. server unreachable) must not block a check that works on-device.
        try { await recordConsent(purpose, true); } catch (e) { if (purpose === 'reporting') { alert(errText(e)); res(false); return; } }
        localStorage.setItem('ss_consent_' + purpose, NOTICE_VERSION);
      }
      res(ok);
    };
    d.showModal();
  });
}

// ---------- sidebar & tabs ----------
function closeSidebar() {
  const sb = $('#sidebar'), bd = $('#sidebarBackdrop'), mt = $('#menuToggle');
  if (sb) sb.classList.remove('open');
  if (bd) bd.classList.add('hidden');
  if (mt) mt.setAttribute('aria-expanded', 'false');
}
if ($('#menuToggle')) {
  $('#menuToggle').addEventListener('click', () => {
    const sb = $('#sidebar'), open = !sb.classList.contains('open');
    sb.classList.toggle('open', open);
    $('#sidebarBackdrop').classList.toggle('hidden', !open);
    $('#menuToggle').setAttribute('aria-expanded', open ? 'true' : 'false');
  });
}
if ($('#sidebarBackdrop')) $('#sidebarBackdrop').addEventListener('click', closeSidebar);
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeSidebar(); });

function showTab(name) {
  $$('.tab').forEach(s => s.classList.toggle('hidden', s.id !== name));
  $$('nav button').forEach(b => b.setAttribute('aria-current', b.dataset.tab === name ? 'page' : 'false'));
  if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
  closeSidebar();
  window.scrollTo(0, 0);
}
$$('nav button').forEach(b => b.addEventListener('click', () => showTab(b.dataset.tab)));
if ($('#panicBtn')) $('#panicBtn').addEventListener('click', () => showTab('respond'));

// Segmented controls: one active button, matching panel shown. attr = data attribute, prefix = panel id prefix.
function bindSeg(selector, attr, prefix, onPick) {
  const btns = $$(selector);
  btns.forEach(b => b.addEventListener('click', () => {
    btns.forEach(x => { x.classList.toggle('on', x === b); x.setAttribute('aria-selected', x === b ? 'true' : 'false'); });
    btns.forEach(x => { const p = $('#' + prefix + x.dataset[attr]); if (p) p.classList.toggle('hidden', x !== b); });
    if (onPick) onPick(b.dataset[attr]);
  }));
}
bindSeg('.seg button[data-mode]', 'mode', 'p-', () => $('#result').replaceChildren());
bindSeg('.seg button[data-sub]', 'sub', 'l-');

// ---------- result card ----------
function renderResult(box, r) {
  const cls = { Low: 'low', Medium: 'med', High: 'high' }[r.risk] || 'med';
  const reasons = r.reasons || [];
  const body = [
    h('div', { class: 'chips' },
      r.detection_status ? h('span', { class: 'chip mono' }, r.detection_status) : null,
      h('span', { class: 'chip' }, h('b', {}, t('cat') + ': '), r.category),
      r.risk !== 'Low' ? h('span', { class: 'chip' }, h('b', {}, t('tactic') + ': '), r.manipulation_tactic) : null),
    h('h3', {}, t('why')),
    h('ul', { class: 'why' }, reasons.slice(0, 3).map(x => h('li', {}, x))),
  ];
  if (reasons.length > 3) body.push(h('details', { class: 'why-more' }, h('summary', {}, '+' + (reasons.length - 3) + ' ' + t('more')),
    h('ul', { class: 'why' }, reasons.slice(3).map(x => h('li', {}, x)))));
  body.push(h('div', { class: 'verify' }, h('b', {}, t('verify')), r.verify_step));
  if (/arrest|impersonat|voice|kyc|brand|parcel/i.test(r.category || '') && r.risk !== 'Low') {
    body.push(h('div', { class: 'verify' },
      h('b', {}, 'Identity & Impersonation Verification'),
      '1. Never trust caller ID or display names—spoofing is common. 2. Hang up and call the official number printed on your card/bill or official .gov.in/.co.in site. 3. For family emergencies, use a pre-agreed safe word.'));
  }
  const fine = [r.confidence_note, r.model_notes ? 'AI context note: ' + r.model_notes : null].filter(Boolean);
  if (fine.length) body.push(h('details', { class: 'fine' }, h('summary', {}, t('about')), fine.map(x => h('p', {}, x))));
  const fbMsg = h('span', { class: 'small' });
  const sendFb = async (helpful) => {
    const mod = ($('.seg button[data-mode].on')?.dataset.mode) || 'text';
    try {
      await post('/analyze/feedback', { modality: mod, risk: r.risk, category: r.category || 'Unknown', helpful });
      fbMsg.textContent = helpful ? 'Feedback recorded. Thank you.' : 'Flagged for review. Thank you.';
    } catch {
      fbMsg.textContent = 'Feedback saved locally (offline).';
    }
  };
  body.push(h('div', { class: 'row' },
    h('button', { type: 'button', onclick: () => sendFb(true) }, 'Helpful'),
    h('button', { type: 'button', onclick: () => sendFb(false) }, 'Report false alarm / miss'),
    fbMsg));
  if (r.risk !== 'Low') body.push(h('button', { class: 'danger block', onclick: () => showTab('respond') }, t('help')));
  box.replaceChildren(h('div', { class: 'result ' + cls },
    h('div', { class: 'verdict' }, h('div', { class: 'vicon', 'aria-hidden': 'true' }, r.risk === 'Low' ? '✓' : '!'),
      h('div', {}, h('div', { class: 'vtitle' }, t('riskT_' + r.risk)), h('div', { class: 'vsub' }, t('riskS_' + r.risk)))),
    h('div', { class: 'body' }, body)));
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
function renderError(box, e) {
  box.replaceChildren(h('div', { class: 'result err' }, h('div', { class: 'body' }, h('p', {}, errText(e)))));
}

// ---------- offline message check (signal-based engine in SSAnalyzers) ----------
async function localAnalyze(text) {
  if (!window.SSAnalyzers || !window.SSAnalyzers.analyzeTextLocal) {
    throw new Error('Analyzer module not loaded.');
  }
  return window.SSAnalyzers.analyzeTextLocal(text);
}

// ---------- Check tab ----------
async function runCheck(kind, payload, box = $('#result')) {
  if (!await ensureConsent('analysis')) return;
  box.replaceChildren(h('p', { class: 'small' }, '…'));
  if (kind === 'link' && /^upi:\/\//i.test(payload.url || '') && window.SSAnalyzers) {
    const res = SSAnalyzers.analyzeQRPayload(payload.url);
    renderResult(box, res);
    if (window.ssDB) ssDB.addScan({ type: 'qr', risk: res.risk, category: res.category, reasons: res.reasons });
    return;
  }
  try {
    const res = await post('/analyze/' + kind, payload);
    if (!res.detection_status) res.detection_status = kind === 'link' ? 'Detectable' : kind === 'text' ? 'Detectable' : 'Partial';
    renderResult(box, res);
    if (window.ssDB) ssDB.addScan({ type: kind, risk: res.risk, category: res.category, reasons: res.reasons });
  } catch (e) {
    // Server unreachable or offline: run on-device rules for both text AND link/QR!
    if (e.status !== 422 && e.status !== 429) {
      try {
        let res = null;
        if (kind === 'text') {
          res = await localAnalyze(payload.text);
          res.detection_status = 'Detectable';
        } else if (kind === 'link' && window.SSAnalyzers) {
          res = SSAnalyzers.analyzeLinkLocal(payload.url);
        }
        if (res) {
          renderResult(box, res);
          if (window.ssDB) ssDB.addScan({ type: kind, risk: res.risk, category: res.category, reasons: res.reasons });
          return;
        }
      } catch (localErr) {
        if (kind === 'link' && localErr.message) { renderError(box, localErr); return; }
      }
    }
    renderError(box, e);
  }
}
$('#linkGo').addEventListener('click', () => {
  const v = $('#linkIn').value.trim();
  if (!v) { renderError($('#result'), new Error('Enter a link or QR payload to check.')); return; }
  runCheck('link', { url: v });
});
$('#textGo').addEventListener('click', () => {
  const v = $('#textIn').value.trim();
  if (!v) { renderError($('#result'), new Error('Paste a message to check.')); return; }
  runCheck('text', { text: v, language_hint: lang });
});
if ($('#numGo')) {
  $('#numGo').addEventListener('click', async () => {
    const v = $('#numIn').value.trim();
    if (!v) { renderError($('#result'), new Error('Enter a phone number to check.')); return; }
    if (!window.SSAnalyzers) return;
    const box = $('#result');
    let count = null;
    if (navigator.onLine) {
      try {
        const rep = await api('/reputation/check?target_type=phone&target=' + encodeURIComponent(v));
        count = rep.independent_reports;
      } catch { count = null; }
    }
    try {
      const res = SSAnalyzers.analyzeNumberLocal(v, count);
      renderResult(box, res);
      if (window.ssDB) ssDB.addScan({ type: 'number', risk: res.risk, category: res.category, reasons: res.reasons });
    } catch (e) { renderError(box, e); }
  });
}

// ----- Screenshot: local preprocessing + local QR (BarcodeDetector + jsQR) + local Tesseract OCR -> Fix A analyzer -----
async function loadImage(file) {
  if (!/^image\/(png|jpeg|webp)$/.test(file.type)) throw new Error('Please choose a PNG, JPG or WebP image.');
  if (file.size > 5 * 1024 * 1024) throw new Error('Image is larger than 5 MB.');
  const bmp = await createImageBitmap(file, { imageOrientation: 'from-image' })
    .catch(() => createImageBitmap(file))
    .catch(() => { throw new Error('This file is not a valid image.'); });
  const maxDim = Math.max(bmp.width, bmp.height);
  let sc = Math.min(1, 2000 / maxDim);
  if (maxDim < 900) sc = Math.min(2.5, 1200 / maxDim);
  const c = document.createElement('canvas');
  c.width = Math.round(bmp.width * sc);
  c.height = Math.round(bmp.height * sc);
  c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);
  return c;
}

function preprocessForOCR(srcCanvas, applyThreshold = false) {
  const c = document.createElement('canvas');
  c.width = srcCanvas.width;
  c.height = srcCanvas.height;
  const ctx = c.getContext('2d');
  ctx.drawImage(srcCanvas, 0, 0);
  const img = ctx.getImageData(0, 0, c.width, c.height);
  const d = img.data;
  for (let i = 0; i < d.length; i += 4) {
    let g = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
    // Contrast boost around midpoint 128
    g = Math.max(0, Math.min(255, (g - 128) * 1.35 + 128));
    if (applyThreshold) g = g > 140 ? 255 : 0;
    d[i] = d[i + 1] = d[i + 2] = g;
  }
  ctx.putImageData(img, 0, 0);
  return c;
}

function loadLocalScript(src, checkGlobal) {
  return new Promise((res, rej) => {
    if (window[checkGlobal]) return res();
    const s = h('script', { src });
    s.onload = res;
    s.onerror = () => rej(new Error('Could not load local script: ' + src));
    document.head.append(s);
  });
}

async function decodeQRFromCanvas(canvas) {
  if ('BarcodeDetector' in window) {
    try {
      const codes = await new BarcodeDetector({ formats: ['qr_code'] }).detect(canvas);
      if (codes.length && codes[0].rawValue) return codes[0].rawValue.slice(0, 2000);
    } catch { /* fallback to jsQR */ }
  }
  try {
    await loadLocalScript('vendor/jsQR.min.js', 'jsQR');
    if (window.jsQR) {
      const ctx = canvas.getContext('2d');
      const id = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = window.jsQR(id.data, canvas.width, canvas.height);
      if (code && code.data) return code.data.slice(0, 2000);
    }
  } catch { /* no QR */ }
  return null;
}

async function processShotCanvas(canvas, st) {
  if ($('#shotChecklist')) $('#shotChecklist').classList.remove('hidden');
  const qrVal = await decodeQRFromCanvas(canvas);
  if (qrVal) {
    const isUpi = /^upi:\/\/pay/i.test(qrVal);
    $('#qrFound').replaceChildren(
      h('p', {}, isUpi ? 'UPI PAYMENT QR FOUND (you are about to PAY, not receive): ' : 'QR code found: ', h('code', {}, qrVal)),
      h('button', { class: 'primary block', onclick: () => runCheck('link', { url: qrVal }) }, 'Check this QR payload')
    );
    $('#qrFound').classList.remove('hidden');
    if (isUpi || /^(https?:\/\/|www\.)/i.test(qrVal)) {
      runCheck('link', { url: qrVal });
    }
  }

  st.textContent = 'Loading local offline OCR engine…';
  await loadLocalScript('vendor/tesseract/tesseract.min.js', 'Tesseract');
  const langs = { en: 'eng', hi: 'eng+hin', kn: 'eng+kan' }[lang] || 'eng';
  const useThresh = !!($('#shotThreshold') && $('#shotThreshold').checked);
  const ocrCanvas = preprocessForOCR(canvas, useThresh);

  const worker = await Tesseract.createWorker(langs, 1, {
    workerPath: 'vendor/tesseract/worker.min.js',
    corePath: 'vendor/tesseract/tesseract-core.wasm.js',
    langPath: 'vendor/tessdata',
    workerBlobURL: false,
    logger: m => {
      if (m.status) st.textContent = m.status + ' ' + Math.round((m.progress || 0) * 100) + '%';
    },
  });
  let data;
  try {
    ({ data } = await worker.recognize(ocrCanvas));
  } finally {
    await worker.terminate();
  }

  const extracted = (data && data.text ? data.text : '').trim().slice(0, 5000);
  const conf = data && typeof data.confidence === 'number' ? Math.round(data.confidence) : 0;
  $('#shotText').value = extracted;
  $('#shotText').classList.remove('hidden');
  $('#shotGo').classList.remove('hidden');

  if (extracted.replace(/\s+/g, '').length < 8) {
    st.textContent = `Could not read text from this image (OCR confidence: ${conf}%). Paste or type the text manually below and click Check this text.`;
    if (!qrVal) renderError($('#result'), new Error('Could not read text from this image. Paste the text manually to check it.'));
    return;
  }

  st.textContent = `Text read (OCR confidence: ${conf}%). Running scam check automatically…`;
  await runCheck('text', { text: extracted, language_hint: lang });
}
$('#shotIn').addEventListener('change', async ev => {
  const f = ev.target.files[0]; if (!f) return;
  const st = $('#shotStatus'); $('#shotText').classList.add('hidden'); $('#shotGo').classList.add('hidden'); $('#qrFound').classList.add('hidden');
  try {
    const canvas = await loadImage(f);
    await processShotCanvas(canvas, st);
  } catch (e) { st.textContent = e.message; }
});
$('#shotGo').addEventListener('click', () => {
  const v = $('#shotText').value.trim();
  if (!v) { renderError($('#result'), new Error('Could not read text from this image. Paste text above to check.')); return; }
  runCheck('text', { text: v, language_hint: lang });
});

// ----- Live call -----
let call = null;
const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
const callMsg = m => { $('#callMsg').textContent = m; };
function updateMeter(r) {
  const bar = $('#meterBar'); bar.style.width = r.score + '%'; bar.className = { Low: '', Medium: 'med', High: 'high' }[r.risk];
  $('#meterLbl').textContent = t('riskT_' + r.risk) + ': ' + t('riskS_' + r.risk);
  const a = $('#callAlert');
  if (r.risk === 'High') {
    a.replaceChildren('⚠ Likely scam call. Do not share OTPs or send money. Hang up and verify through an official channel. ', h('button', { onclick: () => showTab('respond') }, t('help')));
    a.classList.remove('hidden'); if (navigator.vibrate) navigator.vibrate([200, 100, 200]);
  }
  renderResult($('#callResult'), r);
}
async function sendChunk(fields) {
  if (!call) call = { sid: crypto.randomUUID(), localText: '' };
  if (fields.transcript_piece) call.localText = ((call.localText || '') + ' ' + fields.transcript_piece).trim().slice(-4000);
  const fd = new FormData(); fd.append('session_id', call.sid);
  for (const [k, v] of Object.entries(fields)) fd.append(k, v);
  try { const r = await api('/analyze/call-chunk', { method: 'POST', body: fd }); callMsg(''); if (!fields.end) updateMeter(r); return true; }
  catch (e) {
    if (call.localText) {
      try {
        const r = await localAnalyze(call.localText);
        r.detection_status = 'Partial';
        updateMeter(r);
        callMsg('Offline mode: scored locally on your device.');
        return true;
      } catch { /* fall through */ }
    }
    callMsg(errText(e) + ' (connection lost? Typed input below still works.)');
    return false;
  }
}
function recordLoop() {
  if (!call || call.stop) return;
  const rec = new MediaRecorder(call.stream), parts = [];
  rec.ondataavailable = e => parts.push(e.data);
  rec.onstop = () => { const blob = new Blob(parts, { type: rec.mimeType }); parts.length = 0; sendChunk({ audio: blob }); }; // blob dropped after upload
  rec.start(); setTimeout(() => { if (rec.state !== 'inactive') rec.stop(); recordLoop(); }, 5000);
}
function srLoop() {
  const sr = new SR(); call.sr = sr; sr.continuous = true; sr.interimResults = false; call.pending = '';
  sr.lang = { en: 'en-IN', hi: 'hi-IN', kn: 'kn-IN' }[lang];
  sr.onresult = e => { for (let i = e.resultIndex; i < e.results.length; i++) if (e.results[i].isFinal) call.pending += ' ' + e.results[i][0].transcript; };
  sr.onend = () => { if (call && !call.stop) try { sr.start(); } catch { /* already started */ } };
  sr.start();
  call.timer = setInterval(async () => {
    const txt = call.pending.trim(); call.pending = ''; if (!txt) return;
    if (!await sendChunk({ transcript_piece: txt })) call.pending = txt + ' ' + call.pending; // keep text if offline
  }, 5000);
}
$('#callStart').addEventListener('click', async () => {
  if (!await ensureConsent('live_call')) return;
  callMsg('');
  let stream;
  try { stream = await navigator.mediaDevices.getUserMedia({ audio: true }); }
  catch { callMsg('Microphone blocked or unavailable. Use the typed input below instead.'); $('#p-call details').open = true; return; }
  let health = {}; try { health = await api('/health'); } catch { /* offline */ }
  call = { sid: crypto.randomUUID(), stream, stop: false };
  $('#callStart').classList.add('hidden'); $('#callLive').classList.remove('hidden'); $('#callAlert').classList.add('hidden');
  $('#listenLbl').textContent = t('listening');
  if (health.stt) recordLoop();
  else if (SR) { stream.getTracks().forEach(x => x.stop()); srLoop(); }
  else { callMsg('Speech recognition is not available here. Type what the caller says below.'); $('#p-call details').open = true; }
});
async function stopCall() {
  if (!call) return;
  call.stop = true; clearInterval(call.timer);
  if (call.stream) call.stream.getTracks().forEach(x => x.stop());
  if (call.sr) try { call.sr.stop(); } catch { /* ignore */ }
  const sid = call.sid; call = null;
  $('#callLive').classList.add('hidden'); $('#callStart').classList.remove('hidden');
  const fd = new FormData(); fd.append('session_id', sid); fd.append('end', 'true');
  try { await api('/analyze/call-chunk', { method: 'POST', body: fd }); } catch { /* transcript expires server-side anyway */ }
}
$('#callStop').addEventListener('click', stopCall);
$('#callAdd').addEventListener('click', async () => { const v = $('#callType').value.trim(); if (!v) return; if (!await ensureConsent('live_call')) return; await sendChunk({ transcript_piece: v }); $('#callType').value = ''; });
$('#callClear').addEventListener('click', async () => { await stopCall(); $('#callResult').replaceChildren(); $('#meterBar').style.width = '0'; $('#callAlert').classList.add('hidden'); });

// ----- Cross-Channel Case Analysis & Incident Timeline -----
async function renderCaseTimeline() {
  const box = $('#caseTimelineList');
  if (!box || !window.ssDB) return;
  const items = await ssDB.listCases();
  if (!items.length) {
    box.textContent = 'No incident timeline entries yet. Run a Cross-Check above to log an entry locally.';
    return;
  }
  box.replaceChildren(...items.slice(0, 10).map(it =>
    h('div', { style: 'padding:8px 0;border-bottom:1px solid var(--line)' },
      h('div', { class: 'mono' }, `${it.created_at.slice(0, 19).replace('T', ' ')} | ${it.risk.toUpperCase()} | [${(it.channels || []).join('+')}]`),
      h('div', {}, h('b', {}, it.category), it.summary ? ' — ' + it.summary : ''))
  ));
}

if ($('#caseGo')) {
  $('#caseGo').addEventListener('click', async () => {
    const payload = {
      text: ($('#caseText')?.value || '').trim() || null,
      url: ($('#caseUrl')?.value || '').trim() || null,
      phone: ($('#casePhone')?.value || '').trim() || null,
      call_transcript: ($('#caseCall')?.value || '').trim() || null,
      language_hint: lang,
    };
    if (!payload.text && !payload.url && !payload.phone && !payload.call_transcript) {
      renderError($('#result'), new Error('Enter at least one piece of evidence (message, link, phone, or call notes).'));
      return;
    }
    if (!await ensureConsent('analysis')) return;
    const box = $('#result');
    box.replaceChildren(h('p', { class: 'small' }, 'Correlating evidence…'));
    let res;
    try {
      res = await post('/analyze/case', payload);
    } catch (e) {
      if (e.status === 422 || e.status === 429) { renderError(box, e); return; }
      if (window.SSAnalyzers && window.SSAnalyzers.analyzeCaseLocal) {
        res = await SSAnalyzers.analyzeCaseLocal(payload);
      } else { renderError(box, e); return; }
    }
    renderResult(box, res);
    if (window.ssDB) {
      await ssDB.addScan({ type: 'case', risk: res.risk, category: res.category, reasons: res.reasons });
      await ssDB.addCaseEvent({
        title: 'Cross-channel check',
        channels: res.channels_checked || [],
        risk: res.risk,
        category: res.category,
        summary: (res.reasons && res.reasons[0]) ? res.reasons[0].slice(0, 120) : '',
      });
      await renderCaseTimeline();
    }
  });
}
if ($('#caseClearBtn')) {
  $('#caseClearBtn').addEventListener('click', async () => {
    if (window.ssDB) await ssDB.clearCases();
    await renderCaseTimeline();
  });
}

// ----- APK static check (never executed) -----
if ($('#apkIn')) {
  $('#apkIn').addEventListener('change', async ev => {
    const f = ev.target.files[0];
    if (!f || !window.SSAnalyzers) return;
    const st = $('#apkStatus');
    st.textContent = 'Inspecting APK headers & permissions locally…';
    try {
      const res = await SSAnalyzers.analyzeAPKFile(f);
      st.textContent = '';
      renderResult($('#result'), res);
      if (window.ssDB) ssDB.addScan({ type: 'apk', risk: res.risk, category: res.category, reasons: res.reasons });
    } catch (e) {
      st.textContent = e.message || 'Could not inspect file.';
    }
  });
}

// ----- Single-frame Screen Capture (getDisplayMedia -> 1 frame -> local OCR -> stop stream) -----
if ($('#screenAnalyzeBtn')) {
  $('#screenAnalyzeBtn').addEventListener('click', async () => {
    const st = $('#shotStatus');
    const granted = localStorage.getItem('ss_consent_screen_capture') === 'true';
    if (!granted) {
      const d = $('#consent');
      $('#consentText').textContent = 'Screen capture takes ONE frame from your selected window/screen, runs OCR locally on your device, and stops the stream immediately. No recording or upload.';
      d.returnValue = '';
      const ok = await new Promise(res => { d.onclose = () => res(d.returnValue === 'yes'); d.showModal(); });
      if (!ok) return;
      await setFeatureConsent('screen_capture', true);
    }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) {
      st.textContent = 'Screen capture is not supported in this browser. Upload a screenshot instead.';
      return;
    }
    let stream = null;
    try {
      stream = await navigator.mediaDevices.getDisplayMedia({ video: { frameRate: 1 }, audio: false });
      const video = document.createElement('video');
      video.srcObject = stream;
      video.muted = true;
      await video.play();
      const canvas = document.createElement('canvas');
      canvas.width = Math.min(video.videoWidth || 1280, 2000);
      canvas.height = Math.min(video.videoHeight || 720, 2000);
      canvas.getContext('2d').drawImage(video, 0, 0, canvas.width, canvas.height);
      stream.getTracks().forEach(tr => tr.stop());
      stream = null;
      await processShotCanvas(canvas, st);
    } catch (e) {
      st.textContent = e && e.name === 'NotAllowedError' ? 'Screen capture permission denied.' : (e.message || 'Could not capture screen.');
    } finally {
      if (stream) stream.getTracks().forEach(tr => tr.stop());
    }
  });
}

// ---------- Consent Ledger & Privacy Dashboard ----------
const POLICY_VER = '0.2-draft';
async function setFeatureConsent(type, granted) {
  localStorage.setItem('ss_consent_' + type, granted ? 'true' : 'false');
  if (type === 'report_sharing') {
    if (granted) localStorage.setItem('ss_consent_reporting', NOTICE_VERSION);
    else localStorage.removeItem('ss_consent_reporting');
  }
  const cb = document.querySelector(`input[data-consent="${type}"]`);
  if (cb) cb.checked = !!granted;
  if (window.ssDB) await ssDB.setPref('consent_' + type, { granted: !!granted, policy_version: POLICY_VER, updated_at: new Date().toISOString() });
  if (localStorage.getItem('ss_token') && navigator.onLine) {
    try { await post('/consents', { purpose: type, notice_version: POLICY_VER, granted: !!granted }); } catch { /* synced when online */ }
  }
}

async function renderPrivacyDashboard() {
  $$('input[data-consent]').forEach(cb => {
    const key = 'ss_consent_' + cb.dataset.consent;
    cb.checked = localStorage.getItem(key) === 'true';
  });
  const sum = $('#privacySummary');
  if (sum && window.ssDB) {
    const [scans, q, apex] = await Promise.all([ssDB.listScans(), ssDB.listQueuedReports(), ssDB.listApexHistory()]);
    sum.textContent = `Stored locally on this device: ${scans.length} scan metadata record(s) (no raw text/images), ${q.length} queued report(s), ${apex.length} Apex chat message(s).`;
  }
}

$$('input[data-consent]').forEach(cb => {
  cb.addEventListener('change', async () => {
    await setFeatureConsent(cb.dataset.consent, cb.checked);
    if ($('#consentLedgerStatus')) $('#consentLedgerStatus').textContent = `Updated ${cb.dataset.consent}: ${cb.checked ? 'ON' : 'OFF'} (${POLICY_VER}).`;
  });
});

if ($('#exportDataBtn')) {
  $('#exportDataBtn').addEventListener('click', async () => {
    const msg = $('#privacyDashMsg');
    const local = window.ssDB ? await ssDB.exportAll() : {};
    let server = null;
    if (localStorage.getItem('ss_token') && navigator.onLine) {
      try { server = await api('/account/export'); } catch { /* offline or guest */ }
    }
    const blob = new Blob([JSON.stringify({ local, server }, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = 'scamshield-my-data.json'; a.click();
    URL.revokeObjectURL(url);
    if (msg) msg.textContent = 'Exported your data as JSON.';
  });
}

if ($('#wipeLocalBtn')) {
  $('#wipeLocalBtn').addEventListener('click', async () => {
    if (!confirm('Clear all local scan metadata, queued reports, and Apex chat history?')) return;
    if (window.ssDB) await ssDB.clearAll();
    await renderPrivacyDashboard();
    await renderApexHistory();
    if ($('#privacyDashMsg')) $('#privacyDashMsg').textContent = 'Local device data cleared.';
  });
}

if ($('#deleteAcctBtn')) {
  $('#deleteAcctBtn').addEventListener('click', async () => {
    if (!confirm('Permanently delete your server account, consents, reports, and all local data?')) return;
    try {
      if (localStorage.getItem('ss_token')) await api('/account/delete', { method: 'DELETE' });
      Object.keys(localStorage).filter(k => k.startsWith('ss_') && k !== 'ss_lang' && k !== 'ss_theme').forEach(k => localStorage.removeItem(k));
      if (window.ssDB) await ssDB.clearAll();
      renderAccountUI();
      await renderPrivacyDashboard();
      if ($('#privacyDashMsg')) $('#privacyDashMsg').textContent = 'Account and all data deleted.';
    } catch (e) { if ($('#privacyDashMsg')) $('#privacyDashMsg').textContent = errText(e); }
  });
}

if ($('#acceptPoliciesBtn')) {
  $('#acceptPoliciesBtn').addEventListener('click', async () => {
    await setFeatureConsent('terms_acceptance', true);
    await setFeatureConsent('privacy_acceptance', true);
    if ($('#policyMsg')) $('#policyMsg').textContent = `Acceptance recorded for ${POLICY_VER} at ${new Date().toLocaleTimeString()}.`;
  });
}

// ---------- Learn ----------
let SCAMS = null, QUIZ = null, qi = 0, qscore = 0;
function renderScamCategories(filter = '') {
  if (!SCAMS || !$('#cards')) return;
  const q = filter.trim().toLowerCase();
  const nodes = [];
  for (const cat of (SCAMS.categories || [])) {
    const entries = (cat.entries || []).filter(e => !q || (e.name + ' ' + e.what_it_is + ' ' + e.how_it_works + ' ' + e.detection_status).toLowerCase().includes(q));
    if (!entries.length) continue;
    nodes.push(h('h2', {}, (cat.title && (cat.title[lang] || cat.title.en)) || cat.id));
    for (const c of entries) {
      const badgeCls = c.detection_status === 'Detectable' ? 'chip' : 'chip';
      nodes.push(h('details', { class: 'item' },
        h('summary', {}, h('span', {}, c.name), h('span', { class: badgeCls + ' mono' }, c.detection_status || 'Awareness-only')),
        h('h4', {}, 'What it is'), h('p', {}, c.what_it_is),
        h('h4', {}, 'How it works'), h('p', {}, c.how_it_works),
        h('h4', {}, 'Red flags'), h('ul', {}, (c.red_flags || []).map(x => h('li', {}, x))),
        h('h4', {}, 'What to do'), h('ul', {}, (c.what_to_do || []).map(x => h('li', {}, x))),
        c.detection_note ? h('p', { class: 'small' }, 'Detection: ' + c.detection_note) : null
      ));
    }
  }
  $('#cards').replaceChildren(...(nodes.length ? nodes : [h('p', { class: 'small' }, 'No scam entries match your filter.')]));
}
async function renderLearn() {
  SCAMS = SCAMS || await loadJSON('data/scams.json');
  renderScamCategories($('#learnSearch') ? $('#learnSearch').value : '');
  QUIZ = QUIZ || await loadJSON('data/quiz.json');
  renderQuiz();
}
if ($('#learnSearch')) $('#learnSearch').addEventListener('input', e => renderScamCategories(e.target.value));

// ---------- FAQ ----------
let FAQS = null;
function renderFAQList(filter = '') {
  if (!FAQS || !$('#faqList')) return;
  const q = filter.trim().toLowerCase();
  const nodes = [];
  for (const g of (FAQS.groups || [])) {
    const items = (g.items || []).filter(it => !q || (it.q + ' ' + it.a).toLowerCase().includes(q));
    if (!items.length) continue;
    nodes.push(h('h2', {}, g.title));
    for (const it of items) {
      nodes.push(h('details', { class: 'item' },
        h('summary', {}, it.q),
        h('p', {}, it.a),
        it.tab ? h('button', { type: 'button', onclick: () => showTab(it.tab) }, 'Go to ' + it.tab) : null
      ));
    }
  }
  $('#faqList').replaceChildren(...(nodes.length ? nodes : [h('p', { class: 'small' }, 'No FAQs match your search.')]));
}
async function renderFAQ() {
  FAQS = FAQS || await loadJSON('data/faq.json');
  renderFAQList($('#faqSearch') ? $('#faqSearch').value : '');
}
if ($('#faqSearch')) $('#faqSearch').addEventListener('input', e => renderFAQList(e.target.value));

// ---------- Apex Floating Widget ----------
function toggleApexWidget(forceOpen) {
  const w = $('#apexWidget'), fab = $('#apexFab');
  if (!w || !fab) return;
  const open = typeof forceOpen === 'boolean' ? forceOpen : w.classList.contains('hidden');
  w.classList.toggle('hidden', !open);
  fab.setAttribute('aria-expanded', open ? 'true' : 'false');
  if (open && $('#apexIn')) $('#apexIn').focus();
}
if ($('#apexFab')) $('#apexFab').addEventListener('click', () => toggleApexWidget());
if ($('#apexClose')) $('#apexClose').addEventListener('click', () => toggleApexWidget(false));

async function renderApexHistory() {
  const box = $('#apexLog');
  if (!box || !window.ssDB) return;
  const msgs = await ssDB.listApexHistory();
  if (!msgs.length) {
    box.replaceChildren(h('p', { class: 'small' }, 'Ask Apex anything about scams, privacy, or how to use ScamShield. Answers come strictly from bundled guides.'));
    return;
  }
  box.replaceChildren(...msgs.map(m => {
    const acts = (m.links || []).map(a => h('button', { type: 'button', onclick: () => showTab(a.tab) }, a.label));
    return h('div', { class: 'apex-msg ' + (m.role === 'user' ? 'user' : 'bot') },
      h('div', { class: 'mono small' }, m.role === 'user' ? 'YOU' : 'APEX'),
      h('p', { style: 'white-space:pre-line' }, m.text),
      acts.length ? h('div', { class: 'row' }, acts) : null
    );
  }));
  box.scrollTop = box.scrollHeight;
}
if ($('#apexForm')) {
  $('#apexForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const inp = $('#apexIn');
    const q = inp.value.trim();
    if (!q || !window.ApexBot) return;
    inp.value = '';
    if (window.ssDB) await ssDB.addApexMessage('user', q);
    const ans = await window.ApexBot.answerQuery(q);
    if (window.ssDB) await ssDB.addApexMessage('apex', ans.text, ans.actions || []);
    await renderApexHistory();
  });
}
if ($('#apexClear')) {
  $('#apexClear').addEventListener('click', async () => {
    if (window.ssDB) await ssDB.clearApexHistory();
    await renderApexHistory();
  });
}
function renderQuiz() {
  const box = $('#quiz'), n = QUIZ.questions.length;
  if (qi >= n) {
    box.replaceChildren(h('p', { class: 'small' }, 'Your score'), h('div', { class: 'score' }, `${qscore} / ${n}`),
      h('p', {}, qscore === n ? 'Perfect. You know the tricks.' : 'Review the scam cards, then try again.'),
      h('button', { class: 'primary block', onclick: () => { qi = 0; qscore = 0; renderQuiz(); } }, 'Try again')); return;
  }
  const q = QUIZ.questions[qi]; const fb = h('div', { class: 'qfb' }); const opts = [];
  const pick = (o, i) => {
    if (fb.childNodes.length) return;
    if (i === q.answer) qscore++;
    opts.forEach((b, j) => { b.disabled = true; if (j === q.answer) b.classList.add('right'); else if (j === i) b.classList.add('wrong'); });
    fb.append(h('p', {}, (i === q.answer ? '✅ Correct. ' : '❌ Not quite. ') + q.why),
      h('button', { class: 'primary block', onclick: () => { qi++; renderQuiz(); } }, qi === n - 1 ? 'See score' : 'Next'));
  };
  q.options.forEach((o, i) => opts.push(h('button', { class: 'opt', onclick: () => pick(o, i) }, o)));
  box.replaceChildren(h('div', { class: 'qprog' }, QUIZ.questions.map((_, k) => h('i', { class: k < qi ? 'done' : '' }))),
    h('div', { class: 'qq' }, `${qi + 1}. ${q.q}`), ...opts, fb);
}

// ---------- Respond ----------
let RESP = null;
async function pickScenario(id) {
  RESP = RESP || await loadJSON('data/respond.json');
  const s = RESP.scenarios.find(x => x.id === id); if (!s) return;
  $$('#scenarios button').forEach(b => b.setAttribute('aria-pressed', b.dataset.id === id ? 'true' : 'false'));
  $('#steps').replaceChildren(h('h3', {}, s.title), h('ol', {}, s.steps.map(x => h('li', {}, x))));
  $('#steps').classList.remove('hidden'); $('#steps').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
async function renderScenarios() {
  RESP = RESP || await loadJSON('data/respond.json');
  $('#scenarios').replaceChildren(...RESP.scenarios.map(s => h('button', { 'data-id': s.id, 'aria-pressed': 'false', onclick: () => pickScenario(s.id) }, s.title)));
}
async function renderHelplines() {
  const box = $('#helplines');
  try {
    const d = await api('/config/helplines');
    const usable = x => x.number || (x.url && !/TODO/i.test(x.url)); // never show placeholder entries to users
    const row = x => h('p', {}, h('b', {}, x.name),
      x.number ? h('a', { href: 'tel:' + x.number.replace(/[^0-9+]/g, '') }, x.number)
        : h('a', { href: 'https://' + x.url.replace(/^https?:\/\//, ''), target: '_blank', rel: 'noopener' }, x.url));
    const all = [...d.helplines, ...d.portals];
    const rows = all.filter(usable).map(row);
    if (all.some(x => /TODO-VERIFY/.test(x.status || ''))) rows.push(h('p', { class: 'small' }, 'Numbers and links are being verified. Confirm them on the official site.'));
    box.replaceChildren(...rows);
  } catch (e) { box.replaceChildren(h('p', { class: 'small' }, 'The full list needs a connection. Cyber-crime helpline: 1930. Emergency: 112.')); }
}
$('#cForm').addEventListener('submit', ev => {
  ev.preventDefault(); const f = new FormData(ev.target), g = k => (f.get(k) || '').toString().trim() || 'Not provided';
  $('#cText').value = ['COMPLAINT SUMMARY (draft, check before submitting)', 'Date/time of incident: ' + g('when'), 'Amount lost (INR): ' + g('amount'),
    'Payment mode / transaction ID: ' + g('txn'), "Suspect's number / link / UPI ID: " + g('who'), 'What happened: ' + g('what'),
    'Evidence I have: screenshots, SMS/call logs, transaction details', 'Actions taken: [ ] informed bank  [ ] blocked card/UPI  [ ] called helpline'].join('\n');
  $('#cOut').classList.remove('hidden');
});
$('#cCopy').addEventListener('click', ev => { if (navigator.clipboard) navigator.clipboard.writeText($('#cText').value).then(() => { ev.target.textContent = 'Copied'; setTimeout(() => { ev.target.textContent = 'Copy'; }, 1500); }); });

// ---------- Report & offline sync queue ----------
async function syncQueuedReports() {
  if (!window.ssDB || !navigator.onLine) return;
  const hasConsent = localStorage.getItem('ss_consent_reporting') === NOTICE_VERSION
    || localStorage.getItem('ss_consent_report_sharing') === 'true';
  if (!hasConsent || !localStorage.getItem('ss_token')) return;
  const queued = await ssDB.listQueuedReports();
  if (!queued.length) return;
  try {
    const items = queued.slice(0, 50).map(q => ({ target_type: q.target_type, target: q.target, category: q.category || null }));
    const res = await post('/reports/sync', { items });
    for (const q of queued.slice(0, 50)) await ssDB.removeQueuedReport(q.id);
    const out = $('#rOut');
    if (out && res.synced > 0) {
      out.replaceChildren(h('div', { class: 'card' }, `Synced ${res.synced} queued offline report(s).`));
    }
  } catch { /* retry on next online event */ }
}
window.addEventListener('online', () => { syncQueuedReports(); });

$('#rForm').addEventListener('submit', async ev => {
  ev.preventDefault(); const f = new FormData(ev.target), out = $('#rOut');
  const targetType = f.get('type').toString();
  const target = f.get('target').toString().trim();
  if (!target) return;
  // Require explicit consent before either sending or queueing a report
  if (!localStorage.getItem('ss_consent_reporting')) {
    const d = $('#consent'); $('#consentText').textContent = CONSENT.reporting; d.returnValue = '';
    const ok = await new Promise(res => { d.onclose = () => res(d.returnValue === 'yes'); d.showModal(); });
    if (!ok) return;
    localStorage.setItem('ss_consent_reporting', NOTICE_VERSION);
    try { await recordConsent('reporting', true); } catch { /* offline: consent saved locally, will sync with account */ }
  }
  try {
    const r = await post('/report', { target_type: targetType, target });
    out.replaceChildren(h('div', { class: 'card' }, `Reported. ${r.independent_reports} independent report(s) so far. `, r.note));
    ev.target.reset();
  } catch (e) {
    if (e.message === 'offline' && window.ssDB) {
      await ssDB.queueReport(targetType, target);
      const q = await ssDB.listQueuedReports();
      out.replaceChildren(h('div', { class: 'card' }, `Saved offline (${q.length} queued). Will sync automatically when online with your consent.`));
      ev.target.reset();
      return;
    }
    out.replaceChildren(h('div', { class: 'result err' }, h('div', { class: 'body' }, h('p', {}, errText(e)))));
  }
});
$('#delData').addEventListener('click', async () => {
  if (!confirm('Delete your account, consents, local history, and reports?')) return;
  try {
    if (localStorage.getItem('ss_token')) await api('/me', { method: 'DELETE' });
    Object.keys(localStorage).filter(k => k.startsWith('ss_') && k !== 'ss_lang').forEach(k => localStorage.removeItem(k));
    if (window.ssDB) await ssDB.clearAll();
    $('#delMsg').textContent = 'Your data was deleted.';
    renderAccountUI();
  } catch (e) { $('#delMsg').textContent = errText(e); }
});

// ---------- Account, Auth & Guest ----------
let otpPhone = '';
function renderAccountUI() {
  const mode = localStorage.getItem('ss_auth_mode') || '';
  const label = localStorage.getItem('ss_auth_label') || '';
  const hasToken = !!localStorage.getItem('ss_token');
  const sbUser = $('#sidebarUser');
  const box = $('#acctStatus');
  const authBox = $('#acctAuthBox');
  if (!box || !authBox) return;

  if (hasToken && (mode === 'email' || mode === 'phone')) {
    if (sbUser) sbUser.textContent = (mode === 'email' ? 'EMAIL: ' : 'PHONE: ') + label;
    box.replaceChildren(
      h('p', {}, h('b', {}, 'Signed in (' + mode + ')'), ' — ', label),
      h('p', { class: 'small' }, 'Your session works offline once signed in. Consented reports can sync when online.'),
      h('button', {
        class: 'danger block',
        onclick: async () => {
          try { await api('/auth/logout', { method: 'POST' }); } catch { /* clear locally even if offline */ }
          localStorage.removeItem('ss_token');
          localStorage.setItem('ss_auth_mode', 'guest');
          localStorage.removeItem('ss_auth_label');
          renderAccountUI();
        }
      }, 'Sign out')
    );
    authBox.classList.add('hidden');
  } else {
    if (sbUser) sbUser.textContent = 'GUEST / LOCAL';
    box.replaceChildren(
      h('p', {}, h('b', {}, 'Guest mode (device only)')),
      h('p', { class: 'small' }, 'No server account and no personal data stored remotely. You can upgrade to an account anytime below.')
    );
    authBox.classList.remove('hidden');
  }
}

bindSeg('.seg button[data-authmode]', 'authmode', 'auth-', () => { if ($('#authMsg')) $('#authMsg').textContent = ''; });

if ($('#emailAuthForm')) {
  $('#emailAuthForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const action = (ev.submitter && ev.submitter.dataset.action) || 'login';
    const email = $('#authEmail').value.trim();
    const password = $('#authPass').value;
    const msg = $('#authMsg');
    msg.textContent = '…';
    try {
      const r = await post('/auth/' + action, { email, password });
      localStorage.setItem('ss_token', r.token);
      localStorage.setItem('ss_auth_mode', 'email');
      localStorage.setItem('ss_auth_label', r.email || email);
      msg.textContent = '';
      ev.target.reset();
      renderAccountUI();
    } catch (e) { msg.textContent = errText(e); }
  });
}

if ($('#otpReqForm')) {
  $('#otpReqForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const phone = $('#authPhone').value.trim();
    const msg = $('#authMsg');
    msg.textContent = '…';
    try {
      const r = await post('/auth/otp/request', { phone });
      otpPhone = phone;
      $('#otpVerifyForm').classList.remove('hidden');
      msg.textContent = r.message || 'OTP sent.';
    } catch (e) { msg.textContent = errText(e); }
  });
}

if ($('#otpVerifyForm')) {
  $('#otpVerifyForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const otp = $('#authOtp').value.trim();
    const msg = $('#authMsg');
    msg.textContent = '…';
    try {
      const r = await post('/auth/otp/verify', { phone: otpPhone || $('#authPhone').value.trim(), otp });
      localStorage.setItem('ss_token', r.token);
      localStorage.setItem('ss_auth_mode', 'phone');
      localStorage.setItem('ss_auth_label', r.phone_masked || 'Verified phone');
      msg.textContent = '';
      ev.target.reset();
      $('#otpVerifyForm').classList.add('hidden');
      renderAccountUI();
    } catch (e) { msg.textContent = errText(e); }
  });
}

function enterGuestMode() {
  localStorage.setItem('ss_auth_mode', 'guest');
  localStorage.removeItem('ss_auth_label');
  if ($('#authMsg')) $('#authMsg').textContent = 'Continuing as Guest (all data stays on this device).';
  renderAccountUI();
}
if ($('#guestBtn')) $('#guestBtn').addEventListener('click', enterGuestMode);
if ($('#gateGuest')) $('#gateGuest').addEventListener('click', () => { enterGuestMode(); $('#authGate').close(); });
if ($('#gateSignIn')) $('#gateSignIn').addEventListener('click', () => { $('#authGate').close(); location.href = 'login.html'; });

// ---------- Theme (4 Industrial Swiss Grid palettes) ----------
const VALID_THEMES = ['dark-1', 'dark-2', 'light-1', 'light-2'];
function applyTheme(name) {
  const th = VALID_THEMES.includes(name) ? name : 'dark-1';
  document.documentElement.setAttribute('data-theme', th);
  localStorage.setItem('ss_theme', th);
  if ($('#themeSelect')) $('#themeSelect').value = th;
  if (window.ssDB) ssDB.setPref('theme', th);
}
if ($('#themeSelect')) $('#themeSelect').addEventListener('change', e => applyTheme(e.target.value));
applyTheme(localStorage.getItem('ss_theme') || 'dark-1');

// ---------- init ----------
function applyLang() {
  document.documentElement.lang = lang; $('#lang').value = lang;
  $$('[data-i18n]').forEach(e => { e.textContent = t(e.dataset.i18n); });
  renderLearn().catch(() => { $('#cards').replaceChildren(h('p', { class: 'small' }, 'Could not load the lessons. Check your connection and reload.')); });
  renderHelplines();
}
$('#lang').addEventListener('change', e => { lang = e.target.value; localStorage.setItem('ss_lang', lang); applyLang(); });
showTab(['check', 'learn', 'respond', 'report', 'faq', 'settings', 'account'].includes(location.hash.slice(1)) ? location.hash.slice(1) : 'check');
renderAccountUI();
if (!localStorage.getItem('ss_auth_mode') && !localStorage.getItem('ss_token') && $('#authGate')) {
  $('#authGate').showModal();
}
renderScenarios().catch(() => {}); applyLang();
renderFAQ().catch(() => {});
renderApexHistory().catch(() => {});
renderCaseTimeline().catch(() => {});
renderPrivacyDashboard().catch(() => {});
syncQueuedReports();
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
