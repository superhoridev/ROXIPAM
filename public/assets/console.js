/**
 * The guest console page. Connects noVNC (vendored under /assets/vendor/novnc, no CDN) to the
 * console relay on this panel's own origin and nowhere else; the browser sends the panel's
 * session cookie and its Origin, the relay does the rest. Screen, keyboard, pointer and the
 * keys a phone keyboard lacks; no power or configuration action exists here.
 */
import RFB from './vendor/novnc/core/rfb.js';
import KeyTable from './vendor/novnc/core/input/keysym.js';
import keysyms from './vendor/novnc/core/input/keysymdef.js';

const root = document.getElementById('con');
const screen = document.getElementById('con-screen');
const state = document.getElementById('con-state');
const note = document.getElementById('con-note');
const noteText = document.getElementById('con-note-text');
const kbd = document.getElementById('con-kbd');
const menu = document.getElementById('con-menu');
const scrim = document.getElementById('con-scrim');
const path = root.dataset.ws || '';
const provider = root.dataset.provider === 'Virtualizor' ? 'Virtualizor' : 'Proxmox';
let rfb = null;
let closeInfo = null;
let opened = false;

function setState(s, text) {
  root.dataset.state = s;
  state.textContent = text;
}

function showNote(text) {
  noteText.textContent = text;
  note.hidden = false;
}

async function diagnose() {
  try {
    const r = await fetch('/console-relay/ping', { credentials: 'same-origin', cache: 'no-store' });
    if (!r.headers.get('X-Roxipam-Console-Relay')) {
      return `This server's web server has no route to the console relay (the nginx location /console-relay/ is missing). Open the guest in ${provider} instead, or ask an admin to run the installer's Repair.`;
    }
  } catch (e) { /* the note below says what is known */ }
  return `The console relay could not be reached. Try again, or open the guest in ${provider}.`;
}

async function onDisconnect() {
  const was = opened;
  rfb = null;
  opened = false;
  kbd.blur();
  setState('off', 'Disconnected');
  if (closeInfo && closeInfo.reason) {
    showNote(closeInfo.reason);
  } else if (was) {
    showNote('The console was closed.');
  } else {
    showNote(await diagnose());
  }
}

function connect() {
  note.hidden = true;
  closeInfo = null;
  opened = false;
  if (!/^\/console-relay\/(proxmox|virtualizor)\/[1-9][0-9]*$/.test(path)) return;
  setState('wait', 'Connecting');
  const ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + path, ['binary']);
  ws.addEventListener('close', e => { closeInfo = { code: e.code, reason: e.reason }; });
  rfb = new RFB(screen, ws, { shared: true });
  rfb.scaleViewport = true;
  rfb.resizeSession = false;
  rfb.focusOnClick = true;
  rfb.addEventListener('connect', () => { opened = true; setState('on', 'Connected'); rfb.focus(); });
  rfb.addEventListener('disconnect', onDisconnect);
  rfb.addEventListener('credentialsrequired', () => rfb && rfb.disconnect());
}

function tap(keysym, code) {
  if (!rfb || !opened) return;
  rfb.sendKey(keysym, code, true);
  rfb.sendKey(keysym, code, false);
}

kbd.addEventListener('input', () => {
  const text = kbd.value;
  kbd.value = '';
  for (const ch of text) {
    if (ch === '\n') tap(KeyTable.XK_Return, 'Enter');
    else tap(keysyms.lookup(ch.codePointAt(0)));
  }
});
kbd.addEventListener('keydown', e => {
  const special = { Backspace: KeyTable.XK_BackSpace, Enter: KeyTable.XK_Return, Tab: KeyTable.XK_Tab, Escape: KeyTable.XK_Escape,
    ArrowUp: KeyTable.XK_Up, ArrowDown: KeyTable.XK_Down, ArrowLeft: KeyTable.XK_Left, ArrowRight: KeyTable.XK_Right };
  if (special[e.key] !== undefined) {
    e.preventDefault();
    tap(special[e.key], e.code);
  }
});

function setMenu(open) {
  if (open) root.dataset.menu = 'open'; else delete root.dataset.menu;
  menu.setAttribute('aria-expanded', open ? 'true' : 'false');
  scrim.hidden = !open;
}

menu.addEventListener('click', () => setMenu(root.dataset.menu !== 'open'));
scrim.addEventListener('click', () => setMenu(false));
document.addEventListener('click', e => {
  if (root.dataset.menu === 'open' && !e.target.closest('#con-keys, #con-menu')) setMenu(false);
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && root.dataset.menu === 'open' && e.target !== kbd) { setMenu(false); menu.focus(); }
});
window.matchMedia('(max-width: 600px)').addEventListener('change', () => setMenu(false));

root.querySelector('.con-keys').addEventListener('click', e => {
  const b = e.target.closest('[data-key]');
  if (!b) return;
  setMenu(false);
  const k = b.dataset.key;
  if (k === 'kbd') { kbd.focus(); return; }
  if (k === 'esc') tap(KeyTable.XK_Escape, 'Escape');
  else if (k === 'tab') tap(KeyTable.XK_Tab, 'Tab');
  else if (k === 'cad' && rfb && opened) rfb.sendCtrlAltDel();
  else if (k === 'full') {
    if (document.fullscreenElement) document.exitFullscreen(); else root.requestFullscreen && root.requestFullscreen().catch(() => {});
  } else if (k === 'end' && rfb) rfb.disconnect();
  if (rfb && opened && k !== 'end') rfb.focus();
});
document.getElementById('con-retry').addEventListener('click', connect);

if (root.dataset.error) {
  setState('off', 'Not available');
  showNote(root.dataset.error);
  document.getElementById('con-retry').hidden = true;
} else {
  connect();
}
