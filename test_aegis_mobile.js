// Automated PERISAI v3.7 Security & Regression Verification Suite for AegisMobile
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = __dirname;
const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
const js = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');
const sw = fs.readFileSync(path.join(ROOT, 'sw.js'), 'utf8');

// 1. Verify JS syntax for app.js and sw.js
new vm.Script(js, { filename: 'app.js' });
new vm.Script(sw, { filename: 'sw.js' });

// 2. Supply-chain & CSP static gate checks (matches deploy.yml rules + inline handler guard)
const forbiddenPattern = new RegExp(
  'eval\\s*\\(|new\\s+Function\\s*\\(|<script[^>]+src=[\'"]https?:',
  'i'
);
for (const [name, content] of [['index.html', html], ['app.js', js], ['sw.js', sw]]) {
  assert.ok(!forbiddenPattern.test(content), `Forbidden supply-chain pattern found in ${name}`);
}
assert.ok(!/\son[a-z]+\s*=/i.test(html), 'index.html must not contain inline on*= event handlers');
assert.ok(html.includes('Content-Security-Policy'), 'index.html must declare Content-Security-Policy');
assert.ok(html.includes('https://dns.quad9.net'), 'CSP must allow Quad9 port-443 DoH');
assert.ok(html.includes('https://1.1.1.1') && html.includes('https://8.8.8.8'), 'CSP must allow direct IP DoH fallbacks');
assert.ok(!html.includes(':5053') && !js.includes(':5053'), 'Dead port :5053 must not appear in index.html or app.js');

// 3. Preserve exact SRI injection anchors in index.html for deploy.yml
assert.ok(html.includes('<link rel="stylesheet" href="style.css">'), 'Missing exact style.css SRI anchor in index.html');
assert.ok(html.includes('<script src="app.js"></script>'), 'Missing exact app.js SRI anchor in index.html');

// 4. DOM ID parity & Service Worker cache-version synchronization
const idsInJs = [...new Set([...js.matchAll(/getElementById\(['"]([^'"]+)['"]\)/g)].map((m) => m[1]))];
const missingIds = idsInJs.filter((id) => !html.includes(`id="${id}"`) && !js.includes(`id="${id}"`));
assert.deepStrictEqual(missingIds, [], `Missing DOM IDs referenced in app.js: ${missingIds.join(', ')}`);

const swCacheMatch = sw.match(/CACHE_NAME\s*=\s*'([^']+)'/);
assert.ok(swCacheMatch, 'CACHE_NAME must exist in sw.js');
assert.strictEqual(swCacheMatch[1], 'aegis-ultimate-v3.7-perisai', 'CACHE_NAME must be updated to v3.7');
assert.ok(js.includes(`'${swCacheMatch[1]}'`), `app.js #btnClearCache must sync with ${swCacheMatch[1]}`);

// 5. Behavioral VM tests for matchesBrandImpersonation(), buildDnsWireQueryBase64Url(), and 128 MB / .LNK guards
function makeStubEl() {
  return {
    style: {},
    value: '',
    textContent: '',
    innerHTML: '',
    disabled: false,
    classList: { toggle: () => {}, add: () => {}, remove: () => {}, contains: () => false },
    addEventListener: () => {},
    getAttribute: () => ''
  };
}

const docListeners = {};
const elements = new Map();
function getEl(id) {
  if (!elements.has(id)) elements.set(id, makeStubEl());
  return elements.get(id);
}

const store = new Map();
const localStorageStub = {
  get length() { return store.size; },
  key: (i) => Array.from(store.keys())[i] || null,
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k)
};

// Expose targeted helpers for unit assertions by running app.js inside isolated VM context
const instrumentedJs = js.replace(
  '  // ========================================================\n  // 8. Live Malicious QR Code Scanner',
  '  globalThis.__aegisTest = { matchesBrandImpersonation, buildDnsWireQueryBase64Url, inspectUrlWithDoh };\n  // ========================================================\n  // 8. Live Malicious QR Code Scanner'
);

const vmCtx = {
  URL,
  URLSearchParams,
  Set,
  Map,
  Uint8Array,
  Uint32Array,
  DataView,
  TextEncoder,
  TextDecoder,
  Blob,
  AbortController,
  btoa: (str) => Buffer.from(str, 'binary').toString('base64'),
  localStorage: localStorageStub,
  sessionStorage: { clear: () => {} },
  navigator: { onLine: false, serviceWorker: { register: async () => ({}) } },
  performance: { now: () => 100 },
  location: { protocol: 'https:', hostname: 'mdirwansah99.github.io', search: '' },
  crypto: { subtle: { digest: async () => new Uint8Array(32).buffer } },
  window: { isSecureContext: true, addEventListener: () => {} },
  document: {
    body: { classList: { toggle: () => {}, contains: () => false } },
    addEventListener: (evt, fn) => { docListeners[evt] = fn; },
    getElementById: getEl,
    querySelectorAll: () => []
  },
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
  alert: () => {},
  confirm: () => true,
  fetch: async () => ({ ok: false })
};
vmCtx.window.crypto = vmCtx.crypto;
vmCtx.window.location = vmCtx.location;
vmCtx.globalThis = vmCtx;

vm.runInNewContext(instrumentedJs, vmCtx);
assert.strictEqual(typeof docListeners.DOMContentLoaded, 'function', 'app.js must attach DOMContentLoaded listener');
docListeners.DOMContentLoaded();

const { matchesBrandImpersonation, buildDnsWireQueryBase64Url, inspectUrlWithDoh } = vmCtx.__aegisTest;

// 5A. Official Malaysian domains & unrelated substring hosts must NOT be flagged
for (const cleanHost of [
  'www.maybank.com.my',
  'maybank2u.com.my',
  'www.rhb.com.my',
  'publicbank.com.my',
  'hongleongconnect.my',
  'myjpj.gov.my',
  'mytax.hasil.gov.my',
  'bankislam.com.my',
  'ipaduser.com'
]) {
  assert.strictEqual(
    matchesBrandImpersonation(cleanHost).length,
    0,
    `Official or unrelated host must NOT trigger brand impersonation: ${cleanHost}`
  );
}

// 5B. Phishing brand impersonation domains MUST be flagged
for (const fakeHost of [
  'maybank2u-verify.com',
  'm2u-login.xyz',
  'padu-semakan.com',
  'cimb-octo.net'
]) {
  assert.ok(
    matchesBrandImpersonation(fakeHost).length > 0,
    `Fake impersonation host MUST be flagged: ${fakeHost}`
  );
}

// 5C. RFC 1035 wireformat DoH base64url query for example.com
assert.strictEqual(
  buildDnsWireQueryBase64Url('example.com'),
  'AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE',
  'RFC 1035 DNS wire query for example.com must match exact base64url'
);
assert.strictEqual(buildDnsWireQueryBase64Url('invalid..host'), null);

// 5D. Offline URL scan sanity check via inspectUrlWithDoh
(async () => {
  const outBox = makeStubEl();
  await inspectUrlWithDoh('https://www.maybank.com.my', outBox);
  assert.ok(outBox.innerHTML.includes('SELAMAT DIKUNJUNGI'), 'www.maybank.com.my must pass cleanly');

  const fakeBox = makeStubEl();
  await inspectUrlWithDoh('https://maybank2u-verify.com/login', fakeBox);
  assert.ok(fakeBox.innerHTML.includes('BAHAYA'), 'maybank2u-verify.com must be flagged as BAHAYA');

  console.log('ALL PERISAI v3.7 AEGIS-MOBILE SECURITY & REGRESSION CHECKS PASSED');
})();
