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
    const risk = total >= 6 ? 'High' : total >= 3 ? 'Medium' : 'Low';
    const cats = {};
    scored.forEach(f => { if (f.cat) cats[f.cat] = (cats[f.cat] || 0) + f.w; });
    const category = Object.keys(cats).sort((a, b) => cats[b] - cats[a])[0] || defaultCat;
    const top = [...scored].sort((a, b) => b.w - a.w)[0];
    let score = Math.min(100, total * 10);
    score = risk === 'Low' ? Math.min(score, 29) : risk === 'Medium' ? Math.max(30, Math.min(score, 59)) : Math.max(60, score);
    const conf = {
      Low: 'Low means our rules found no known red flags. It is NOT a guarantee: new scams can slip through.',
      Medium: 'Some warning signs found, but genuine messages/links can sometimes look similar. Verify before acting.',
      High: 'Several strong scam signs detected. This is an automated estimate, not proof. Verify via official channels.',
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
      F.push({ w: 2, reason: `Uses the '.${tld}' ending, which is common on throwaway scam sites.`, cat: 'Suspicious link (possible phishing)', tac: 'Deception' });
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

  window.SSAnalyzers = { analyzeLinkLocal, analyzeQRPayload, analyzeNumberLocal, analyzeAPKFile };
})();
