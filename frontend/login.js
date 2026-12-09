'use strict';
(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  const savedTheme = localStorage.getItem('ss_theme');
  if (savedTheme) document.documentElement.setAttribute('data-theme', savedTheme);

  let otpPhone = '';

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

  async function postJson(path, body) {
    const r = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    let data = {};
    try { data = await r.json(); } catch { /* ignore */ }
    if (!r.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Request failed');
    return data;
  }

  $('#emailAuthForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const action = (ev.submitter && ev.submitter.dataset.action) || 'login';
    const email = $('#authEmail').value.trim();
    const password = $('#authPass').value;
    const msg = $('#authMsg');
    msg.textContent = 'Signing in…';
    try {
      const r = await postJson('/auth/' + action, { email, password });
      localStorage.setItem('ss_token', r.token);
      localStorage.setItem('ss_auth_mode', 'email');
      localStorage.setItem('ss_auth_label', r.email || email);
      location.href = 'index.html';
    } catch (e) { msg.textContent = e.message; }
  });

  $('#otpReqForm').addEventListener('submit', async ev => {
    ev.preventDefault();
    const phone = $('#authPhone').value.trim();
    const msg = $('#authMsg');
    msg.textContent = 'Requesting OTP…';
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
    msg.textContent = 'Verifying…';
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
    location.href = 'index.html';
  });
})();
