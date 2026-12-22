'use strict';
/* The second sign-in step: submit at six digits, a passkey, the countdown and the resend cooldown. */
(function () {
  const code = document.getElementById('code');
  if (code) code.addEventListener('input', () => {
    const digits = code.value.replace(/\D/g, '');
    if (digits.length === 6 && !code.dataset.sent) { code.dataset.sent = '1'; document.getElementById('totp-form').requestSubmit(); }
  });
  const passkey = document.getElementById('step-passkey');
  if (passkey) {
    const err = document.getElementById('login-err');
    const fail = (message) => { err.textContent = message; err.classList.add('show'); };
    passkey.onclick = async () => {
      if (!Passkeys.supported()) { fail('This browser cannot use passkeys here. Passkeys need HTTPS.'); return; }
      passkey.disabled = true;
      err.classList.remove('show');
      try { window.location.assign((await Passkeys.signIn()).next); return; } catch (e) {
        fail(e.status ? e.message : `The passkey was cancelled, or this device has none for ${location.hostname}.`);
      }
      passkey.disabled = false;
    };
  }
  const ttl = document.getElementById('mfa-ttl');
  const end = Date.now() + Number(ttl.dataset.ttl) * 1000;
  const tick = () => {
    const s = Math.max(0, Math.round((end - Date.now()) / 1000));
    ttl.textContent = s > 0 ? `expires in ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}` : 'expired';
    if (s > 0) setTimeout(tick, 1000);
  };
  tick();
  const resend = document.getElementById('resend-btn');
  if (resend) {
    const label = resend.querySelector('span');
    const until = Date.now() + Number(resend.dataset.wait) * 1000;
    const wait = () => {
      const s = Math.max(0, Math.round((until - Date.now()) / 1000));
      resend.disabled = s > 0;
      label.textContent = s > 0 ? `Send a new code (${s} s)` : 'Send a new code';
      if (s > 0) setTimeout(wait, 1000);
    };
    wait();
  }
})();
