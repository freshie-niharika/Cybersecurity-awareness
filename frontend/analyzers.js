'use strict';
// On-device analyzers for ScamShield (works 100% offline).
// Honest Detection Matrix labels: 'Detectable', 'Partial', 'Awareness-only'.
(function () {
  const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rebrand.ly', 'shorturl.at', 'tiny.cc', 'ow.ly', 'rb.gy', 't.ly', 's.id', 'v.gd', 'bitly.com']);
  const ODD_TLDS = new Set(['xyz', 'top', 'click', 'icu', 'vip', 'buzz', 'cfd', 'sbs', 'rest', 'monster', 'tk', 'ml', 'ga', 'cf', 'gq', 'cc', 'support', 'work', 'loan', 'bid', 'cyou', 'quest', 'zip', 'mov']);
  const MULTI_SUFFIX = new Set(['co.in', 'gov.in', 'nic.in', 'org.in', 'net.in', 'ac.in', 'res.in', 'firm.in']);
  const PATH_WORDS = /login|verify|update|kyc|secure|refund|claim|reward|otp|banking/i;

  // TODO-VERIFY all official domains before release
  const BRANDS = [
    ['SBI', ['sbi'], ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com']],
    ['HDFC Bank', ['hdfc'], ['hdfcbank.com']],
    ['ICICI Bank', ['icici'], ['icicibank.com']],
    ['Axis Bank', ['axisbank'], ['axisbank.com']],
    ['Kotak', ['kotak'], ['kotak.com']],
    ['Paytm', ['paytm'], ['paytm.com']],
    ['PhonePe', ['phonepe'], ['phonepe.com']],
    ['Google Pay', ['gpay', 'googlepay'], ['google.com', 'pay.google.com']],
    ['Amazon', ['amazon'], ['amazon.in', 'amazon.com', 'amazonaws.com']],
    ['Flipkart', ['flipkart'], ['flipkart.com']],
    ['IRCTC', ['irctc'], ['irctc.co.in']],
    ['India Post', ['indiapost'], ['indiapost.gov.in']],
    ['UIDAI / Aadhaar', ['uidai', 'aadhaar', 'aadhar'], ['uidai.gov.in']],
    ['Income Tax', ['incometax'], ['incometax.gov.in', 'incometaxindia.gov.in']],
  ];

  function deglyph(s) {
    return s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/\$/g, 's').replace(/rn/g, 'm').replace(/vv/g, 'w');
  }

  function regDomain(host) {
    const parts = host.split('.');
    const n = parts.length >= 3 && MULTI_SUFFIX.has(parts.slice(-2).join('.')) ? 3 : 2;
    return parts.slice(-n).join('.');
  }

  function lev(a, b) {
    const dp = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      let prev = dp[0];
      dp[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const tmp = dp[j];
        dp[j] = a[i - 1] === b[j - 1] ? prev : 1 + Math.min(prev, dp[j], dp[j - 1]);
        prev = tmp;
      }
    }
    return dp[b.length];
  }

  function scoreToResult(findings, defaultCat, verifyMap, matrixLabel, noteSuffix) {
    const scored = findings.filter(f => f.w > 0);
    const total = scored.reduce((a, f) => a + f.w, 0);
    const risk = total >= 12 ? 'Critical' : total >= 5 ? 'High' : total >= 3 ? 'Medium' : 'Low';
    const cats = {};
    scored.forEach(f => { if (f.cat) cats[f.cat] = (cats[f.cat] || 0) + f.w; });
    const category = Object.keys(cats).sort((a, b) => cats[b] - cats[a])[0] || defaultCat;
    const top = [...scored].sort((a, b) => b.w - a.w)[0];
    let score = Math.min(100, total * 10);
    score = risk === 'Low' ? Math.min(score, 29)
      : risk === 'Medium' ? Math.max(30, Math.min(score, 69))
      : risk === 'High' ? Math.max(70, Math.min(score, 89))
      : Math.max(90, score);
    const conf = {
      Low: 'Low means our rules found no known red flags. It is NOT a guarantee: new scams can slip through.',
      Medium: 'Some warning signs found, but genuine messages/links can sometimes look similar. Verify before acting.',
      High: 'Several strong scam signs detected. This is an automated estimate, not proof. Verify via official channels.',
      Critical: 'Critical coercion pattern detected. Stop communicating, do not pay or share credentials, and preserve evidence.',
    }[risk];
    return {
      risk,
      score,
      category,
      manipulation_tactic: top ? top.tac : 'None detected',
      reasons: [...findings].sort((a, b) => b.w - a.w).map(f => f.reason).concat(findings.length ? [] : ['No known scam patterns matched.']),
      model_notes: null,
      verify_step: (verifyMap && verifyMap[category]) || 'Open the official app or website directly (never via a received link) to verify.',
      confidence_note: `[${matrixLabel}] ${conf}${noteSuffix ? ' ' + noteSuffix : ''}`,
      detection_status: matrixLabel,
    };
  }

  function analyzeLinkLocal(rawUrl) {
    const raw = (rawUrl || '').trim();
    if (!raw || /[\s\n\r]/.test(raw)) throw new Error('Enter one link without spaces.');
    if (/^upi:\/\//i.test(raw)) return analyzeQRPayload(raw);

    const hadScheme = /^[a-z][a-z0-9+.-]*:/i.test(raw);
    let u;
    try { u = new URL(hadScheme ? raw : 'http://' + raw); }
    catch { throw new Error('Enter a valid link.'); }

    const scheme = u.protocol.replace(':', '').toLowerCase();
    const host = (u.hostname || '').toLowerCase();
    const F = [];
    if (scheme !== 'http' && scheme !== 'https') {
      F.push({ w: 4, reason: `Uses an unusual link type ('${scheme}:') that is not a normal web page.`, cat: 'Suspicious link (possible phishing)', tac: 'Deception' });
      return scoreToResult(F, 'Suspicious link (possible phishing)', null, 'Detectable', 'Checked on-device.');
    }
    if (!host || (!host.includes('.') && !/^\d+$/.test(host))) throw new Error('Enter a valid link.');

    if (scheme === 'http' && hadScheme) {
      F.push({ w: 2, reason: 'Not using HTTPS, so the connection is not encrypted. Genuine banks and shops use HTTPS.', cat: 'Suspicious link (possible phishing)', tac: 'Deception' });
    }
    const isIP = /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || /^\d+$/.test(host);
    if (isIP) {
      F.push({ w: 4, reason: 'The address is a raw IP number, not a named website. Real services use their own domain.', cat: 'Suspicious link (possible phishing)', tac: 'Deception' });
    }
    if (raw.includes('@') || /%40/i.test(raw)) {
      F.push({ w: 4, reason: "Contains '@' in the address. Browsers ignore everything before '@', a trick to disguise the real destination.", cat: 'Suspicious link (possible phishing)', tac: 'Deception' });
    }
    if (SHORTENERS.has(host)) {
      F.push({ w: 3, reason: 'Uses a URL shortener, which hides the final destination until you open it.', cat: 'Suspicious link (possible phishing)', tac: 'Concealment' });
    }
    if (/[^\x00-\x7F]/.test(host) || host.includes('xn--')) {
      F.push({ w: 4, reason: 'Domain uses international/homoglyph characters (punycode) that can imitate letters of a real brand.', cat: 'Fake website / brand lookalike', tac: 'Impersonation' });
    }
    const tld = host.split('.').pop();
    if (ODD_TLDS.has(tld) && !isIP) {
      F.push({ w: 3, reason: `Uses the '.${tld}' ending, which is common on throwaway scam sites.`, cat: 'Suspicious link (possible phishing)', tac: 'Deception' });
    }
    const lureWords = host.split(/[-.]+/).filter(w => ['prize', 'winner', 'lucky', 'reward', 'gift', 'cashback', 'claim', 'refund', 'kyc', 'login', 'verify', 'facebook', 'bank'].includes(w));
    if (lureWords.length) {
      F.push({ w: 3, reason: `The domain name contains scam-lure words: ${lureWords.join(', ')}.`, cat: 'Suspicious link (possible phishing)', tac: 'Deception' });
    }
    const reg = regDomain(host);
    const dg = deglyph(host);
    for (const [brand, tokens, official] of BRANDS) {
      if (official.includes(reg)) continue;
      const hit = tokens.some(tk => dg.includes(tk) || host.split('.').some(lbl => lbl.length >= 4 && lev(deglyph(lbl), tk) <= 1));
      if (hit) {
        F.push({ w: 5, reason: `Looks like an impersonation of ${brand}, but '${reg}' is not on its official domain list.`, cat: 'Fake website / brand lookalike', tac: 'Impersonation' });
        break;
      }
    }
    if (PATH_WORDS.test(u.pathname + u.search) && !BRANDS.some(([, , off]) => off.includes(reg))) {
      F.push({ w: 1, reason: 'URL path contains sensitive action words (login/verify/kyc/refund/otp).', cat: 'Suspicious link (possible phishing)', tac: 'Urgency' });
    }
    return scoreToResult(F, 'No red flags found', null, 'Detectable', 'Checked on-device.');
  }

  function analyzeQRPayload(payload) {
    const raw = (payload || '').trim();
    if (!raw) throw new Error('Empty QR code.');
    if (/^upi:\/\/pay/i.test(raw)) {
      let pa = '', pn = '', am = '';
      try {
        const u = new URL(raw);
        pa = u.searchParams.get('pa') || '';
        pn = u.searchParams.get('pn') || '';
        am = u.searchParams.get('am') || '';
      } catch { /* ignore */ }
      const F = [
        { w: 6, reason: 'This QR code is a UPI PAYMENT-INTENT link: scanning it means YOU ARE ABOUT TO PAY, not receive money.', cat: 'UPI / QR payment trap', tac: 'Deception' },
        ...(pn || pa ? [{ w: 1, reason: `Payee in QR: ${pn || 'Unknown'} (${pa || 'no UPI ID shown'})${am ? ', Amount: ₹' + am : ''}.`, cat: 'UPI / QR payment trap', tac: 'Deception' }] : []),
      ];
      return scoreToResult(F, 'UPI / QR payment trap', { 'UPI / QR payment trap': 'Never scan a QR code or enter your UPI PIN to RECEIVE money. Only pay verified merchants you intend to pay.' }, 'Detectable', 'Decoded in-browser.');
    }
    if (/^(https?:\/\/|www\.|[a-z0-9-]+\.[a-z]{2,})/i.test(raw)) {
      const res = analyzeLinkLocal(raw);
      res.reasons.unshift('Decoded from QR code: ' + raw.slice(0, 120));
      return res;
    }
    const F = [{ w: 1, reason: 'QR contains non-URL text: ' + raw.slice(0, 120), cat: 'QR payload', tac: 'None detected' }];
    return scoreToResult(F, 'QR payload', null, 'Detectable', 'Decoded in-browser.');
  }

  function analyzeNumberLocal(rawPhone, communityCount = null) {
    const cleaned = (rawPhone || '').replace(/[\s\-().]/g, '');
    if (!cleaned || !/^\+?\d{6,15}$/.test(cleaned)) {
      throw new Error('Enter a valid phone number (digits with optional + country code).');
    }
    const F = [];
    let norm10 = null;
    if (/^(\+91|91)?[6-9]\d{9}$/.test(cleaned)) {
      norm10 = cleaned.slice(-10);
      F.push({ w: 0, reason: 'Matches Indian 10-digit mobile format (+91 [6-9]XXXXXXXXX). Format alone does not prove caller identity. (TODO-VERIFY)' });
    } else if (/^(\+91|0)?140\d{7}$/.test(cleaned) || /^160\d{7}$/.test(cleaned)) {
      F.push({ w: 0, reason: 'Matches Indian telemarketing/service prefix (140/160 series; TODO-VERIFY TRAI allocation).' });
    } else if (cleaned.startsWith('+') && !cleaned.startsWith('+91')) {
      F.push({ w: 3, reason: 'International country code outside India (+91). Unexpected international calls claiming to be Indian police/CBI/customs are a common scam sign.', cat: 'Impersonation / unknown caller', tac: 'Spoofing / authority' });
    } else if (/^1800\d{6,7}$/.test(cleaned)) {
      F.push({ w: 0, reason: 'Toll-free 1800 format. Still verify the number on the official bank/company website—scammers also rent toll-free numbers. (TODO-VERIFY)' });
    } else {
      F.push({ w: 2, reason: 'Unusual or non-standard number format for Indian mobile/landline calls. (TODO-VERIFY)', cat: 'Suspicious number format', tac: 'Unknown' });
    }

    if (communityCount !== null && communityCount > 0) {
      const w = communityCount >= 10 ? 6 : communityCount >= 3 ? 3 : 1;
      F.push({ w, reason: `Reported ${communityCount} time(s) by independent ScamShield users (hashed count only).`, cat: 'Community-reported number', tac: 'Reported indicator' });
    } else if (communityCount === null) {
      F.push({ w: 0, reason: 'Offline mode: community report count could not be checked.' });
    } else {
      F.push({ w: 0, reason: '0 community reports in ScamShield so far (not a guarantee—new scam numbers appear daily).' });
    }

    return {
      ...scoreToResult(F, 'Number check', null, 'Partial', 'Cannot verify caller identity (Spoofing is possible).'),
      normalized10: norm10,
    };
  }

  async function analyzeAPKFile(file) {
    if (!file) throw new Error('Choose an APK file.');
    if (file.size > 50 * 1024 * 1024) throw new Error('File is larger than 50 MB.');
    const name = (file.name || '').toLowerCase();
    const F = [];
    if (!name.endsWith('.apk')) {
      F.push({ w: 2, reason: 'File does not end in .apk. Only Android .apk packages can be inspected here.', cat: 'Suspicious file', tac: 'Unknown' });
    } else {
      F.push({ w: 2, reason: 'Android .apk installer file. Receiving .apk files via WhatsApp/SMS is a major malware vector.', cat: 'Malicious APK / spyware risk', tac: 'Control of your device' });
    }
    if (/(wedding|shadi|invite|invitation|challan|echallan|traffic|rto|kyc|bank|aadhaar|pan|reward|pmkisan|yojana|loan|update|support)/i.test(name)) {
      F.push({ w: 4, reason: `Filename ('${file.name.slice(0, 60)}') matches common WhatsApp APK lure themes (wedding invite, challan, KYC/bank update).`, cat: 'Malicious APK / spyware risk', tac: 'Social engineering lure' });
    }

    // Best-effort static scan of header + up to 2 MB for ZIP magic & permission strings (never executed)
    const slice = file.slice(0, Math.min(file.size, 2 * 1024 * 1024));
    const buf = new Uint8Array(await slice.arrayBuffer());
    const isZip = buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05);
    if (!isZip) {
      F.push({ w: 3, reason: 'File header is not a valid ZIP/APK archive (could be disguised or corrupted).', cat: 'Malicious APK / spyware risk', tac: 'Deception' });
    } else {
      const ascii = new TextDecoder('latin1').decode(buf);
      const utf16 = new TextDecoder('utf-16le').decode(buf.subarray(0, Math.min(buf.length, 1024 * 1024)));
      const hay = ascii + '\n' + utf16;
      const perms = [
        ['READ_SMS', 4, 'Requests READ_SMS (can read your banking OTPs).'],
        ['RECEIVE_SMS', 4, 'Requests RECEIVE_SMS (can intercept incoming OTPs).'],
        ['BIND_ACCESSIBILITY_SERVICE', 5, 'Requests Accessibility Service (can read screen and tap buttons for you).'],
        ['BIND_DEVICE_ADMIN', 5, 'Requests Device Admin (makes the app very hard to uninstall).'],
        ['REQUEST_INSTALL_PACKAGES', 3, 'Requests permission to install other apps silently.'],
        ['READ_CONTACTS', 2, 'Requests READ_CONTACTS (used by predatory loan apps for harassment).'],
      ];
      for (const [p, w, msg] of perms) {
        if (hay.includes(p)) F.push({ w, reason: msg, cat: 'Malicious APK / spyware risk', tac: 'Excessive permissions' });
      }
    }
    return scoreToResult(
      F,
      'Malicious APK / spyware risk',
      { 'Malicious APK / spyware risk': 'Never install .apk files sent over WhatsApp, Telegram, or SMS. Install apps only from Google Play or official app stores.' },
      'Partial',
      'Best-effort static check only; file was NOT executed.'
    );
  }

  let SIGNALS_CFG = null;
  let RULES_VERIFY = null;

  async function loadSignals() {
    if (!SIGNALS_CFG) SIGNALS_CFG = await fetch('data/signals.json').then(r => r.json());
    if (!RULES_VERIFY) RULES_VERIFY = await fetch('data/rules.json').then(r => r.json()).catch(() => ({ verify: {} }));
    return SIGNALS_CFG;
  }

  function normalizeText(text, cfg) {
    let t = (text || '').normalize('NFKC')
      .replace(/[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g, '')
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u201c\u201d]/g, '"')
      .toLowerCase()
      .replace(/\s+/g, ' ')
      .trim();
    for (const w of (cfg.spaced_words || [])) {
      const rx = new RegExp('(?<![a-z0-9])' + w.split('').join('[\\s.\\-_]*') + '(?![a-z0-9])', 'gi');
      t = t.replace(rx, w);
    }
    const map = cfg.obfuscation_map || {};
    t = t.replace(/[a-z0-9$@]+/g, tok => {
      if (!/[a-z]/.test(tok)) return tok;
      return tok.split('').map(ch => map[ch] || ch).join('');
    });
    return t;
  }

  function comboCategory(groups, norm) {
    if (groups.has('AUTHORITY') && groups.has('THREAT') && (groups.has('SECRECY') || groups.has('MONEY_ASK'))) return 'Digital arrest / authority impersonation';
    if (groups.has('PARCEL') && (groups.has('AUTHORITY') || groups.has('MONEY_ASK') || groups.has('URGENCY') || groups.has('THREAT'))) return 'Parcel / courier scam';
    if (groups.has('FAMILY_EMERGENCY')) return 'Family emergency / voice-clone scam';
    if (groups.has('MONEY_ASK') && groups.has('TASK_JOB')) return 'Fake job / task scam';
    if (groups.has('LOAN_HARASSMENT')) return 'Loan / advance-fee scam';
    if (groups.has('INVESTMENT')) return 'Investment / trading scam';
    if (groups.has('REMOTE_ACCESS') && /\b(anydesk|teamviewer|quick ?support|rustdesk|screen ?shar|\.apk)\b/.test(norm)) return 'Remote-access app scam';
    if (groups.has('PRIZE')) return 'Lottery / prize scam';
    if ((groups.has('THREAT') || groups.has('AUTHORITY')) && (groups.has('URGENCY') || groups.has('LINK') || groups.has('CONTACT_ASK') || groups.has('CREDENTIAL') || groups.has('REMOTE_ACCESS'))) {
      if (/\b(electricity|power|gas|water|broadband|fastag|dth|bijli|bescom|msedcl)\b/.test(norm)) return 'Utility bill / disconnection scam';
      if (/\b(kyc|pan|aadhaar|aadhar|account|a\/c|khata|sim|card|upi|refund|tax|itr|gst)\b|ಕೆವೈಸಿ|ಆಧಾರ್|केवाईसी|आधार/.test(norm)) return 'KYC / UPI refund / account-block fraud';
      return groups.has('AUTHORITY') ? 'Digital arrest / authority impersonation' : 'KYC / UPI refund / account-block fraud';
    }
    if (groups.has('REMOTE_ACCESS')) return 'Remote-access app scam';
    if (groups.has('CREDENTIAL')) return 'OTP / PIN fraud';
    if (groups.has('TASK_JOB')) return 'Fake job / task scam';
    if (groups.has('PARCEL')) return 'Parcel / courier scam';
    if (groups.has('LINK')) return 'Suspicious link (possible phishing)';
    if (groups.has('THREAT')) return /\b(nude|private|intimate|morphed)\b/.test(norm) ? 'Blackmail / sextortion' : 'Digital arrest / authority impersonation';
    return 'No known scam pattern found';
  }

  async function analyzeTextLocal(text) {
    if (!text || !text.trim()) throw new Error('Enter a message to check.');
    const cfg = await loadSignals();
    const rawClean = text.normalize('NFKC').replace(/[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g, '').trim();
    const urlRx = /(https?:\/\/|www\.)[^\s<>"']+|\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(xyz|top|click|link|icu|cc|vip|cfd|sbs|in|com|org|net)\b[^\s<>"']*/gi;
    const urls = (rawClean.match(urlRx) || []).slice(0, 3);

    const norm = normalizeText(text, cfg);
    const advRx = new RegExp(cfg.advisory_pattern, 'i');
    const txnRx = new RegExp(cfg.txn_alert_pattern, 'i');
    const otpDelRx = new RegExp(cfg.otp_delivery_pattern, 'i');
    const advisory = advRx.test(norm);
    const scanCred = norm.replace(new RegExp(cfg.advisory_pattern, 'ig'), ' ');

    const groups = new Set();
    let F = [];
    for (const [gname, gdata] of Object.entries(cfg.signals || {})) {
      const target = gname === 'CREDENTIAL' ? scanCred : norm;
      const hits = [];
      for (const p of (gdata.patterns || [])) {
        const rx = new RegExp(p, 'gi');
        let m;
        while ((m = rx.exec(target)) !== null) {
          const s = m[0].trim();
          if (s && !hits.includes(s)) hits.push(s);
          if (hits.length >= 2) break;
        }
        if (hits.length >= 2) break;
      }
      if (hits.length) {
        groups.add(gname);
        const hl = hits.slice(0, 2).map(h => `"${h}"`).join(', ');
        F.push({ w: gdata.weight, reason: `[${gname}] ${gdata.label} (Matched: ${hl})`, cat: null, tac: gdata.tactic });
      }
    }

    let linkTotal = 0;
    if (urls.length) {
      groups.add('LINK');
      F.push({ w: 1, reason: `[LINK] Contains a link (Matched: "${urls[0].slice(0, 60)}"). Verify via the official app instead.`, cat: 'Suspicious link (possible phishing)', tac: 'Redirect to scammer' });
      for (const u of urls) {
        try {
          const lr = analyzeLinkLocal(u);
          if (lr.risk !== 'Low') {
            for (const r of lr.reasons.slice(0, 2)) {
              if (linkTotal < 6) { const add = lr.risk === 'High' ? 3 : 2; linkTotal += add; F.push({ w: add, reason: r, cat: lr.category, tac: lr.manipulation_tactic }); }
            }
          }
        } catch { /* ignore unparseable URL */ }
      }
    }

    const cat = comboCategory(groups, norm);
    if (groups.size >= 2) {
      F.push({ w: 2, reason: `Multiple scam signals combined (${[...groups].sort().join(', ')}).`, cat, tac: 'Multi-signal coercion' });
    }
    F.forEach(f => { if (f.w > 0 && !f.cat) f.cat = cat; });

    const isGenuineInfo = (
      (txnRx.test(norm) || otpDelRx.test(norm) ||
        /\b(otp|pin|cvv|password|mpin)\b/.test(norm)) &&
      advisory && !groups.has('CREDENTIAL')
    );
    const scamCore = [...groups].filter(g => g !== 'URGENCY' && g !== 'CONTACT_ASK');
    if (isGenuineInfo) {
      F = F.map(f => ({ ...f, w: 0, cat: null }));
    }
    if (advisory && !groups.has('CREDENTIAL')) {
      F.push({ w: 0, reason: 'Note: the message warns you NOT to share OTP/PIN, which genuine alerts do. Still verify in your official app.' });
    }
    if (txnRx.test(norm)) {
      F.push({ w: 0, reason: 'Note: reads like a transaction alert. Confirm the amount in your own banking app, not via links here.' });
    }
    return scoreToResult(F, 'No known scam pattern found', (RULES_VERIFY && RULES_VERIFY.verify) || {}, 'Detectable', 'Checked on-device.');
  }

  async function analyzeCaseLocal({ text, url, phone, call_transcript }) {
    const parts = [];
    const channels = [];
    let flagged = 0;
    if (text && text.trim()) {
      channels.push('message');
      const tr = await analyzeTextLocal(text);
      if (tr.risk !== 'Low') flagged++;
      parts.push(...tr.reasons.map(r => ({ w: tr.risk === 'High' ? 3 : tr.risk === 'Medium' ? 2 : 0, reason: r, cat: tr.category, tac: tr.manipulation_tactic })));
    }
    if (url && url.trim()) {
      channels.push('link');
      const lr = /^upi:\/\//i.test(url.trim()) ? analyzeQRPayload(url.trim()) : analyzeLinkLocal(url.trim());
      if (lr.risk !== 'Low') flagged++;
      parts.push(...lr.reasons.map(r => ({ w: lr.risk === 'High' ? 3 : lr.risk === 'Medium' ? 2 : 0, reason: r, cat: lr.category, tac: lr.manipulation_tactic })));
    }
    if (call_transcript && call_transcript.trim()) {
      channels.push('call');
      const cr = await analyzeTextLocal(call_transcript);
      if (cr.risk !== 'Low') flagged++;
      parts.push(...cr.reasons.map(r => ({ w: cr.risk === 'High' ? 3 : cr.risk === 'Medium' ? 2 : 0, reason: r, cat: cr.category, tac: cr.manipulation_tactic })));
    }
    if (phone && phone.trim()) {
      channels.push('phone');
      const nr = analyzeNumberLocal(phone.trim(), null);
      if (nr.risk !== 'Low') flagged++;
      parts.push(...nr.reasons.map(r => ({ w: nr.risk === 'High' ? 3 : nr.risk === 'Medium' ? 2 : 0, reason: r, cat: nr.category, tac: nr.manipulation_tactic })));
    }
    if (!channels.length) throw new Error('Enter at least one piece of evidence (message, link, phone, or call transcript).');
    if (flagged >= 2) {
      parts.unshift({ w: 3, reason: `Cross-channel correlation: ${flagged} independent channels show risk signals together.`, cat: parts.find(p => p.cat)?.cat || 'Multi-channel scam', tac: 'Multi-channel attack' });
    }
    return {
      ...scoreToResult(parts, 'No known scam pattern found', (RULES_VERIFY && RULES_VERIFY.verify) || {}, 'Detectable', `Cross-channel check across: ${channels.join(', ')}.`),
      channels_checked: channels,
      flagged_channels: flagged,
    };
  }

  window.SSAnalyzers = { analyzeLinkLocal, analyzeQRPayload, analyzeNumberLocal, analyzeAPKFile, analyzeTextLocal, analyzeCaseLocal };
})();
