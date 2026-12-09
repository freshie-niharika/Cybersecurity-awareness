'use strict';
// Centralized interface localization (separate from analyzed content language).
(function () {
  let DICT = null;
  let CONTENT = null;
  let uiLang = localStorage.getItem('ss_ui_lang') || localStorage.getItem('ss_lang') || 'en';

  async function init() {
    if (!DICT) {
      try { DICT = await fetch('data/translations.json').then(r => r.json()); }
      catch { DICT = { en: {} }; }
    }
    if (!CONTENT) {
      try { CONTENT = await fetch('data/content_i18n.json').then(r => r.json()); }
      catch { CONTENT = {}; }
    }
    document.documentElement.lang = uiLang;
    return DICT;
  }

  function getContent(section, key) {
    if (!CONTENT || uiLang === 'en' || !CONTENT[uiLang]) return null;
    const sec = CONTENT[uiLang][section];
    return sec ? sec[key] || null : null;
  }

  function getLang() { return uiLang; }

  function setLang(next) {
    uiLang = ['en', 'hi', 'kn'].includes(next) ? next : 'en';
    localStorage.setItem('ss_ui_lang', uiLang);
    localStorage.setItem('ss_lang', uiLang);
    document.documentElement.lang = uiLang;
  }

  function t(key) {
    if (!DICT) return key;
    return (DICT[uiLang] && DICT[uiLang][key]) || (DICT.en && DICT.en[key]) || key;
  }

  function applyDOM(root = document) {
    root.querySelectorAll('[data-i18n]').forEach(el => {
      const val = t(el.dataset.i18n);
      if (val && val !== el.dataset.i18n) el.textContent = val;
    });
    root.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
      const val = t(el.dataset.i18nPlaceholder);
      if (val && val !== el.dataset.i18nPlaceholder) el.setAttribute('placeholder', val);
    });
  }

  function translateResult(r) {
    if (!r || !DICT || uiLang === 'en') return r;
    const d = DICT[uiLang] || {};
    const cat = (d.categories && d.categories[r.category]) || r.category;
    const ver = (d.verify_steps && d.verify_steps[r.category]) || r.verify_step;
    return { ...r, category: cat, verify_step: ver };
  }

  window.SSI18n = { init, getLang, setLang, t, applyDOM, translateResult, getContent };
})();
