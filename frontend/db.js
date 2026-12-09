'use strict';
// ScamShield IndexedDB wrapper: all local-only data (scans metadata, offline report queue, Apex history, prefs).
// Privacy rule: NEVER store raw message text, raw audio, or raw images in scans.
const SS_DB_NAME = 'scamshield-local';
const SS_DB_VERSION = 2;

function openLocalDB() {
  return new Promise((resolve, reject) => {
    if (!('indexedDB' in window)) { reject(new Error('IndexedDB unavailable')); return; }
    const req = indexedDB.open(SS_DB_NAME, SS_DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('scans')) {
        db.createObjectStore('scans', { keyPath: 'id' }).createIndex('created_at', 'created_at');
      }
      if (!db.objectStoreNames.contains('report_queue')) {
        db.createObjectStore('report_queue', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('apex_history')) {
        db.createObjectStore('apex_history', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('prefs')) {
        db.createObjectStore('prefs', { keyPath: 'key' });
      }
      if (!db.objectStoreNames.contains('cases')) {
        db.createObjectStore('cases', { keyPath: 'id' }).createIndex('created_at', 'created_at');
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('IndexedDB open failed'));
  });
}

async function idbTx(store, mode, fn) {
  const db = await openLocalDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, mode);
    const st = tx.objectStore(store);
    const req = fn(st);
    tx.oncomplete = () => resolve(req ? req.result : undefined);
    tx.onerror = () => reject(tx.error || new Error('IndexedDB tx failed'));
  });
}

const ssDB = {
  // Scan metadata only (type, risk, category, reasons, created_at) — no raw content
  async addScan(entry) {
    const rec = {
      id: entry.id || crypto.randomUUID(),
      type: entry.type,
      risk: entry.risk,
      category: entry.category,
      reasons: (entry.reasons || []).slice(0, 5),
      created_at: new Date().toISOString(),
    };
    try { await idbTx('scans', 'readwrite', s => s.put(rec)); } catch { /* ignore if IDB blocked */ }
    return rec;
  },
  async listScans() {
    try { return await idbTx('scans', 'readonly', s => s.getAll()); } catch { return []; }
  },

  // Offline report queue (synced ONLY when user has consented and is online)
  async queueReport(targetType, target, category = null) {
    const rec = {
      id: crypto.randomUUID(),
      target_type: targetType,
      target,
      category,
      created_at: new Date().toISOString(),
    };
    await idbTx('report_queue', 'readwrite', s => s.put(rec));
    return rec;
  },
  async listQueuedReports() {
    try { return await idbTx('report_queue', 'readonly', s => s.getAll()); } catch { return []; }
  },
  async removeQueuedReport(id) {
    try { await idbTx('report_queue', 'readwrite', s => s.delete(id)); } catch { /* ignore */ }
  },

  // Apex local chat history
  async addApexMessage(role, text, links = []) {
    const rec = { id: crypto.randomUUID(), role, text, links, created_at: new Date().toISOString() };
    try { await idbTx('apex_history', 'readwrite', s => s.put(rec)); } catch { /* ignore */ }
    return rec;
  },
  async listApexHistory() {
    try {
      const all = await idbTx('apex_history', 'readonly', s => s.getAll());
      return all.sort((a, b) => a.created_at.localeCompare(b.created_at));
    } catch { return []; }
  },
  async clearApexHistory() {
    try { await idbTx('apex_history', 'readwrite', s => s.clear()); } catch { /* ignore */ }
  },

  // Preferences / consent mirror
  async setPref(key, value) {
    try { await idbTx('prefs', 'readwrite', s => s.put({ key, value, updated_at: new Date().toISOString() })); } catch { /* ignore */ }
  },
  async getPref(key) {
    try {
      const r = await idbTx('prefs', 'readonly', s => s.get(key));
      return r ? r.value : null;
    } catch { return null; }
  },

  // Incident timeline / case evidence entries (local only)
  async addCaseEvent(entry) {
    const rec = {
      id: entry.id || crypto.randomUUID(),
      title: entry.title || 'Incident check',
      channels: entry.channels || [],
      risk: entry.risk || 'Low',
      category: entry.category || '',
      summary: entry.summary || '',
      created_at: new Date().toISOString(),
    };
    try { await idbTx('cases', 'readwrite', s => s.put(rec)); } catch { /* ignore */ }
    return rec;
  },
  async listCases() {
    try {
      const all = await idbTx('cases', 'readonly', s => s.getAll());
      return all.sort((a, b) => b.created_at.localeCompare(a.created_at));
    } catch { return []; }
  },
  async clearCases() {
    try { await idbTx('cases', 'readwrite', s => s.clear()); } catch { /* ignore */ }
  },

  // Export & wipe for Privacy Dashboard / Delete my data
  async exportAll() {
    const [scans, report_queue, apex_history, cases, prefs] = await Promise.all([
      this.listScans(), this.listQueuedReports(), this.listApexHistory(), this.listCases(),
      idbTx('prefs', 'readonly', s => s.getAll()).catch(() => []),
    ]);
    return { exported_at: new Date().toISOString(), scans, report_queue, apex_history, cases, prefs };
  },
  async clearAll() {
    for (const store of ['scans', 'report_queue', 'apex_history', 'cases', 'prefs']) {
      try { await idbTx(store, 'readwrite', s => s.clear()); } catch { /* ignore */ }
    }
  },
};
window.ssDB = ssDB;
