'use strict';
/* Passkeys (WebAuthn) for /login and the Security page. Options arrive from the server with
   binary fields as base64url; responses go back the same way. */
const Passkeys = (function () {
  const b64uToBuf = (s) => {
    const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)).buffer;
  };
  const bufToB64u = (buf) => {
    let s = '';
    new Uint8Array(buf).forEach((b) => { s += String.fromCharCode(b); });
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  async function post(path, body) {
    const res = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { const e = new Error(data.error || `Request failed (${res.status})`); e.status = res.status; throw e; }
    return data;
  }
  function getOptions(opts) {
    const pk = opts.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    (pk.allowCredentials || []).forEach((c) => { c.id = b64uToBuf(c.id); });
    return pk;
  }
  async function finishGet(cred) {
    const r = cred.response;
    return post('/api/auth/passkey/login', {
      id: bufToB64u(cred.rawId),
      clientDataJSON: bufToB64u(r.clientDataJSON),
      authenticatorData: bufToB64u(r.authenticatorData),
      signature: bufToB64u(r.signature),
      userHandle: r.userHandle ? bufToB64u(r.userHandle) : null,
    });
  }
  let pending = null;
  return {
    supported() { return !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext); },
    /* Autofill (conditional UI): resolves with the sign-in result when the user picks a passkey
       from the username field's suggestions, or null when the browser has no conditional UI. */
    async conditional() {
      if (!PublicKeyCredential.isConditionalMediationAvailable || !(await PublicKeyCredential.isConditionalMediationAvailable())) return null;
      pending = new AbortController();
      const publicKey = getOptions(await post('/api/auth/passkey/options'));
      const cred = await navigator.credentials.get({ mediation: 'conditional', publicKey, signal: pending.signal });
      return cred ? finishGet(cred) : null;
    },
    async signIn() {
      if (pending) { pending.abort(); pending = null; }
      const publicKey = getOptions(await post('/api/auth/passkey/options'));
      const cred = await navigator.credentials.get({ publicKey });
      return finishGet(cred);
    },
    async register(name, password) {
      const opts = await post('/api/auth/passkeys/options', { password });
      const pk = opts.publicKey;
      pk.challenge = b64uToBuf(pk.challenge);
      pk.user.id = b64uToBuf(pk.user.id);
      (pk.excludeCredentials || []).forEach((c) => { c.id = b64uToBuf(c.id); });
      const cred = await navigator.credentials.create({ publicKey: pk });
      const r = cred.response;
      return post('/api/auth/passkeys', {
        name,
        id: bufToB64u(cred.rawId),
        clientDataJSON: bufToB64u(r.clientDataJSON),
        attestationObject: bufToB64u(r.attestationObject),
        transports: typeof r.getTransports === 'function' ? r.getTransports() : [],
      });
    },
  };
})();
