'use strict';
/* The sign-in page: a busy button while the form posts, and passkey sign-in when passkeys.js is loaded. */
document.getElementById('login-form').addEventListener('submit', () => {
  const btn = document.getElementById('login-btn');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Authenticating...';
});
window.addEventListener('pageshow', (e) => {
  if (e.persisted) { const btn = document.getElementById('login-btn'); btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-arrow-right-to-bracket" aria-hidden="true"></i> Sign In'; }
});
(function () {
  if (typeof Passkeys === 'undefined' || !Passkeys.supported() || !document.getElementById('passkey-block')) return;
  const block = document.getElementById('passkey-block');
  const btn = document.getElementById('passkey-btn');
  const errBox = document.getElementById('login-err');
  block.hidden = false;
  const showErr = (msg) => { errBox.textContent = msg; errBox.classList.add('show'); };
  const nextField = document.querySelector('#login-form input[name="next"], form input[name="next"]');
  const done = (res) => { window.location.assign(res.next && res.next !== '/' ? res.next : (nextField ? nextField.value : '/')); };
  const fail = (e) => {
    if (!e || e.name === 'AbortError') return;
    if (e.status) { showErr(e.message); return; }
    showErr('Passkey sign-in was cancelled, or this device has no passkey for ' + location.hostname + '.');
  };
  Passkeys.conditional().then((res) => { if (res) done(res); }).catch((e) => { if (e && e.status) fail(e); });
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    errBox.classList.remove('show');
    try { done(await Passkeys.signIn()); } catch (e) { fail(e); }
    btn.disabled = false;
  });
})();
