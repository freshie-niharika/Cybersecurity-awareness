'use strict';
// Apex: Offline retrieval-based assistant grounded ONLY in scams.json, faq.json, and respond.json.
// Never invents facts, statistics, laws, or phone numbers.
(function () {
  const STOP = new Set(['a','an','the','is','are','was','were','am','to','of','in','on','for','and','or','my','me','i','you','it','this','that','what','how','why','can','do','does','if','with','from']);
  const PANIC_RE = /\b(scammed|being scammed|sent money|paid|shared otp|gave otp|gave pin|digital arrest|blackmail|sextort|anydesk|teamviewer|installed apk|hacked|lost money|help me now|emergency|urgent)\b/i;

  let KB = null;

  function tokenize(text) {
    return (text || '')
      .toLowerCase()
      .replace(/[^a-z0-9\u0900-\u097f\u0c80-\u0cff\s]/g, ' ')
      .split(/\s+/)
      .filter(w => w.length > 1 && !STOP.has(w));
  }

  async function buildKB() {
    if (KB) return KB;
    const [scams, faq, resp] = await Promise.all([
      fetch('data/scams.json').then(r => r.json()).catch(() => ({ categories: [] })),
      fetch('data/faq.json').then(r => r.json()).catch(() => ({ groups: [] })),
      fetch('data/respond.json').then(r => r.json()).catch(() => ({ scenarios: [] })),
    ]);
    const docs = [];

    for (const g of (faq.groups || [])) {
      for (const item of (g.items || [])) {
        docs.push({
          kind: 'FAQ',
          title: item.q,
          body: item.a,
          tab: item.tab || 'faq',
          tokens: tokenize(item.q + ' ' + item.q + ' ' + item.a + ' ' + g.title),
        });
      }
    }

    for (const cat of (scams.categories || [])) {
      for (const e of (cat.entries || [])) {
        const text = [e.what_it_is, e.how_it_works, ...(e.red_flags || []), ...(e.what_to_do || []), e.detection_note].join(' ');
        docs.push({
          kind: 'Learn',
          title: e.name + ' [' + (e.detection_status || 'Awareness-only') + ']',
          body: e.what_it_is + '\nWhat to do: ' + (e.what_to_do || []).slice(0, 2).join(' '),
          tab: 'learn',
          tokens: tokenize(e.name + ' ' + e.name + ' ' + text),
        });
      }
    }

    for (const s of (resp.scenarios || [])) {
      docs.push({
        kind: 'Respond',
        title: 'Respond: ' + s.title,
        body: (s.steps || []).slice(0, 4).map((st, idx) => `${idx + 1}. ${st}`).join('\n'),
        tab: 'respond',
        scenarioId: s.id,
        tokens: tokenize(s.title + ' ' + s.title + ' ' + (s.steps || []).join(' ')),
      });
    }

    KB = docs;
    return KB;
  }

  function scoreDoc(qTokens, docTokens) {
    if (!qTokens.length || !docTokens.length) return 0;
    const set = new Set(docTokens);
    let hits = 0;
    for (const qt of qTokens) {
      if (set.has(qt)) hits += 2;
      else if (docTokens.some(dt => dt.startsWith(qt) || qt.startsWith(dt))) hits += 1;
    }
    return hits / Math.sqrt(docTokens.length + 4);
  }

  async function answerQuery(query) {
    const docs = await buildKB();
    const qTokens = tokenize(query);
    const isPanic = PANIC_RE.test(query);

    const ranked = docs
      .map(d => ({ doc: d, score: scoreDoc(qTokens, d.tokens) + (isPanic && d.kind === 'Respond' ? 0.8 : 0) }))
      .filter(x => x.score > 0.28)
      .sort((a, b) => b.score - a.score)
      .slice(0, 3);

    if (isPanic) {
      const respDoc = ranked.find(x => x.doc.kind === 'Respond')?.doc || docs.find(d => d.kind === 'Respond');
      const lines = ['Urgent steps — open the Respond tab right away:'];
      if (respDoc) lines.push(respDoc.title + '\n' + respDoc.body);
      return {
        text: lines.join('\n\n'),
        actions: [
          { label: 'Open Respond now', tab: 'respond' },
          { label: 'Check a link/message', tab: 'check' },
        ],
      };
    }

    if (!ranked.length) {
      return {
        text: "I couldn't find an exact match in ScamShield's bundled knowledge base. I only answer from verified app guides and never guess.\n\nTry checking a suspicious link/message in Check, browsing the 6 categories in Learn, or searching FAQ.",
        actions: [
          { label: 'Open Check', tab: 'check' },
          { label: 'Open Learn', tab: 'learn' },
          { label: 'Open FAQ', tab: 'faq' },
        ],
      };
    }

    const top = ranked[0].doc;
    const text = ranked.map(x => `[${x.doc.kind}] ${x.doc.title}\n${x.doc.body}`).join('\n\n');
    const seenTabs = new Set();
    const actions = [];
    for (const x of ranked) {
      if (!seenTabs.has(x.doc.tab)) {
        seenTabs.add(x.doc.tab);
        actions.push({ label: 'Open ' + x.doc.tab.charAt(0).toUpperCase() + x.doc.tab.slice(1), tab: x.doc.tab });
      }
    }
    if (!seenTabs.has('check') && top.kind === 'Learn') {
      actions.push({ label: 'Check something now', tab: 'check' });
    }
    return { text, actions };
  }

  window.ApexBot = { answerQuery };
})();
