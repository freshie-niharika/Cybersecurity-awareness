'use strict';
(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  const savedTheme = localStorage.getItem('ss_theme');
  if (savedTheme) document.documentElement.setAttribute('data-theme', savedTheme);

  let otpPhone = '';

  async function initLang() {
    if (window.SSI18n) {
      await SSI18n.init();
      const sel = $('#loginLang');
      if (sel) {
        sel.value = SSI18n.getLang();
        sel.addEventListener('change', () => {
          SSI18n.setLang(sel.value);
          SSI18n.applyDOM(document);
        });
      }
      SSI18n.applyDOM(document);
    }
  }
  initLang();

  const togglePassword = $('#togglePassword');
  if (togglePassword) {
    togglePassword.addEventListener('click', () => {
      const input = $('#authPass');
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      togglePassword.textContent = showing ? 'Show' : 'Hide';
      togglePassword.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
      togglePassword.setAttribute('aria-pressed', String(!showing));
    });
  }

  $$('.seg button[data-authmode]').forEach(b => {
    b.addEventListener('click', () => {
      $$('.seg button[data-authmode]').forEach(x => {
        const on = x === b;
        x.classList.toggle('on', on);
        x.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      $('#auth-email').classList.toggle('hidden', b.dataset.authmode !== 'email');
      $('#auth-phone').classList.toggle('hidden', b.dataset.authmode !== 'phone');
      $('#authMsg').textContent = '';
    });
  });

  if ($('#demoFillBtn')) {
    $('#demoFillBtn').addEventListener('click', () => {
      $('#authEmail').value = 'demo@scamshield.local';
      $('#authPass').value = 'DemoUser123!';
      $('#authMsg').textContent = window.SSI18n ? SSI18n.t('demo_filled') : 'Demo credentials filled. Click Sign in.';
    });
  }

  async function postJson(path, body) {
    const r = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    let data = {};
    try { data = await r.json(); } catch { /* ignore */ }
    if (!r.ok) throw new Error(typeof data.detail === 'string' ? data.detail : (window.SSI18n ? SSI18n.t('err_generic') : 'Request failed'));
    return data;
  }

  $('#emailAuthForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const action = (ev.submitter && ev.submitter.dataset.action) || 'login';
    const email = $('#authEmail').value.trim();
    const password = $('#authPass').value;
    const msg = $('#authMsg');
    const submitters = $$('#emailAuthForm button[type="submit"]');
    submitters.forEach(button => { button.disabled = true; });
    msg.textContent = action === 'register'
      ? 'Creating account…'
      : (window.SSI18n ? SSI18n.t('signing_in') : 'Signing in…');
    msg.className = 'auth-message';
    try {
      const r = await postJson('/auth/' + action, { email, password });
      localStorage.setItem('ss_token', r.token);
      localStorage.setItem('ss_auth_mode', 'email');
      localStorage.setItem('ss_auth_label', r.email || email);
      location.href = 'index.html';
    } catch (e) {
      msg.textContent = e.message;
      msg.className = 'auth-message error';
    } finally {
      submitters.forEach(button => { button.disabled = false; });
    }
  });

  $('#otpReqForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const phone = $('#authPhone').value.trim();
    const msg = $('#authMsg');
    msg.textContent = window.SSI18n ? SSI18n.t('requesting_otp') : 'Requesting OTP…';
    try {
      const r = await postJson('/auth/otp/request', { phone });
      otpPhone = phone;
      $('#otpVerifyForm').classList.remove('hidden');
      msg.textContent = r.message || 'OTP sent.';
    } catch (e) { msg.textContent = e.message; }
  });

  $('#otpVerifyForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const otp = $('#authOtp').value.trim();
    const msg = $('#authMsg');
    msg.textContent = window.SSI18n ? SSI18n.t('verifying_otp') : 'Verifying…';
    try {
      const r = await postJson('/auth/otp/verify', { phone: otpPhone || $('#authPhone').value.trim(), otp });
      localStorage.setItem('ss_token', r.token);
      localStorage.setItem('ss_auth_mode', 'phone');
      localStorage.setItem('ss_auth_label', r.phone_masked || 'Verified phone');
      location.href = 'index.html';
    } catch (e) { msg.textContent = e.message; }
  });

  $('#guestBtn').addEventListener('click', () => {
    localStorage.setItem('ss_auth_mode', 'guest');
    localStorage.removeItem('ss_auth_label');
    localStorage.removeItem('ss_token');
    location.href = 'index.html';
  });
})();
