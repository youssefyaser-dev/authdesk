import { sign, verify, decode } from './src/jwt.js';
import { totp, base32Decode } from './src/totp.js';
import { Access } from './src/access.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
const SECRET2FA = 'JBSWY3DPEHPK3PXP';
const access = new Access({ viewer: { can: ['docs:read'] }, editor: { inherits: ['viewer'], can: ['docs:write'] }, billing: { can: ['invoices:*'] }, admin: { can: ['*'] } });
const PERMS = ['docs:read', 'docs:write', 'invoices:refund', 'users:delete'];
const FIXED_NOW = 1796000000; // keeps the first screen the same on every load

async function issue() {
  $('tok').value = await sign({ sub: 'nour.said', name: 'Nour Said', roles: ['editor', 'billing'] }, $('sec').value, { expiresIn: 3600, now: () => FIXED_NOW });
  await inspect();
}
async function inspect() {
  let d; const t = $('tok').value.trim();
  try { d = decode(t); } catch (e) { $('dec').innerHTML = `<div class="blk"><b>Problem</b><pre>${esc(e.message)}</pre></div>`; $('st').textContent = 'not a token'; $('st').className = 'pill bad'; $('acc').innerHTML = ''; return; }
  $('dec').innerHTML = `<div class="blk h"><b>Header</b><pre>${esc(JSON.stringify(d.header, null, 2))}</pre></div><div class="blk p"><b>Payload</b><pre>${esc(JSON.stringify(d.payload, null, 2))}</pre></div>`;
  try { await verify(t, $('sec').value, { now: () => FIXED_NOW }); $('st').textContent = 'signature valid'; $('st').className = 'pill'; }
  catch (e) { $('st').textContent = e.message; $('st').className = 'pill bad'; }
  const roles = d.payload.roles || [];
  $('acc').innerHTML = '<tr><th>Permission</th><th>Allowed</th></tr>' + PERMS.map((p) => { const ok = access.can(roles, p); return `<tr><td>${p}</td><td class="${ok ? 'y' : 'n'}">${ok ? 'yes' : 'no'}</td></tr>`; }).join('');
}
let last = -1;
async function tick(fixed) {
  const now = fixed ?? Math.floor(Date.now() / 1000), c = await totp(base32Decode(SECRET2FA), now), left = 30 - (now % 30);
  $('code').textContent = c.slice(0, 3) + ' ' + c.slice(3); $('fill').style.width = (left / 30) * 100 + '%'; $('sub').textContent = `Changes in ${left}s`;
}
$('mk').onclick = issue; $('tok').addEventListener('input', inspect); $('sec').addEventListener('input', inspect);
$('theme').onclick = () => { const d = document.documentElement; d.dataset.theme = d.dataset.theme === 'dark' ? '' : 'dark'; };
const fixed = new URLSearchParams(location.search).get('t');
await issue(); await tick(fixed ? +fixed : undefined);
if (!fixed) setInterval(() => tick(), 1000);
window.__ready = true;
