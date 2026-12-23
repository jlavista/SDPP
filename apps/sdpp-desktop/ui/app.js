// SDPP Desktop UI. Talks only to the local sdpp process (same origin, secret token).
const TOKEN = document.querySelector('meta[name="sdpp-token"]').content;
const $ = id => document.getElementById(id);
let INFO = { native: false, window: false, defaultTsa: [], saveDir: '', keysDir: '' };

// Keep drops outside a picker from navigating the app window.
for (const event of ['dragover', 'drop']) window.addEventListener(event, e => e.preventDefault());

// ---------- helpers ----------

function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(node.dataset, v);
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c === undefined || c === null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

class ApiError extends Error {
  constructor(message, field) { super(message); this.field = field; }
}

async function api(path, body) {
  let res;
  try {
    res = await fetch(path, {
      method: 'POST',
      headers: { 'X-SDPP-Token': TOKEN, 'Content-Type': 'application/json' },
      body: JSON.stringify(body ?? {}),
    });
  } catch {
    throw new ApiError('SDPP Desktop is not running. Start it again to continue.');
  }
  const data = await res.json().catch(() => ({ error: res.statusText || 'Request failed' }));
  if (!res.ok) throw new ApiError(data.error || 'Request failed', data.field);
  return data;
}

async function upload(file) {
  let res;
  try {
    res = await fetch(`/api/upload?name=${encodeURIComponent(file.name)}`, {
      method: 'POST',
      headers: { 'X-SDPP-Token': TOKEN, 'Content-Type': 'application/octet-stream' },
      body: file,
    });
  } catch {
    throw new ApiError('SDPP Desktop is not running. Start it again to continue.');
  }
  const data = await res.json().catch(() => ({ error: res.statusText }));
  if (!res.ok) throw new ApiError(data.error || 'Upload failed', data.field);
  return data;
}

const downloadUrl = id => `/download/${encodeURIComponent(id)}?t=${encodeURIComponent(TOKEN)}`;

// saveLink downloads a result in a browser; in the app window it opens a native Save dialog instead.
function saveLink(id, name, label, attrs = {}) {
  return h('a', {
    class: 'button', ...attrs, href: downloadUrl(id), download: name,
    onclick: async e => {
      if (!INFO.window || !INFO.native) return;
      e.preventDefault();
      try {
        const r = await api('/api/save-as', { id });
        if (r.path) toast(`Saved ${r.path}`);
      } catch (err) { toast(err.message); }
    },
  }, label);
}
function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

let toastTimer;
function toast(message) {
  const t = $('toast');
  t.textContent = message;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
}

async function copyText(text, what) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} copied`);
  } catch {
    toast('Copy failed; select the text and copy it manually');
  }
}

const ICONS = {
  verified: 'M20 6 9 17l-5-5',
  invalid: 'M18 6 6 18M6 6l12 12',
  other: 'M12 8v5M12 16.5v.01',
};

function icon(kind) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', 'verdict-icon');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  if (kind === 'other') {
    const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    c.setAttribute('cx', '12'); c.setAttribute('cy', '12'); c.setAttribute('r', '9.5');
    c.setAttribute('stroke-width', '1.8');
    svg.append(c);
  }
  const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  p.setAttribute('d', ICONS[kind] || ICONS.other);
  svg.append(p);
  return svg;
}

function card(kind, title, ...body) {
  return h('section', { class: 'verdict-card', dataset: { kind } },
    h('div', { class: 'verdict-head' }, kind === 'busy' ? h('span', { class: 'spinner', 'aria-hidden': 'true' }) : icon(kind), h('strong', { text: title })),
    h('div', { class: 'verdict-body' }, ...body));
}

const busyCard = text => card('busy', text);
const fact = (term, ...value) => h('div', { class: 'verdict-fact' }, h('dt', { text: term }), h('dd', {}, ...value));
const facts = (...rows) => h('dl', { class: 'verdict-facts' }, ...rows.filter(Boolean));

function errorCard(title, err) {
  return card('invalid', title, h('p', { class: 'verdict-reason' }, err.message || String(err)));
}

function markInvalid(form, field) {
  form.querySelectorAll('[aria-invalid=true]').forEach(el => el.removeAttribute('aria-invalid'));
  const map = {
    sign: { file: 'sign-file-btn', key: 'sign-key-btn', passphrase: 'sign-pass', domain: 'sign-domain', selector: 'sign-selector', folder: 'sign-folder', source: 'sign-source', tsa: 'sign-tsa', history: 'sign-history-btn' },
    keygen: { domain: 'kg-domain', selector: 'kg-selector', passphrase: 'kg-pass', alg: 'kg-alg-87' },
    check: { domain: 'ck-domain', selector: 'ck-selector' },
    publish: { domain: 'publish-domain', history: 'publish-history-btn' },
    verify: { file: 'verify-file-btn', sidecar: 'verify-sidecar-btn', expectedDomain: 'verify-expected' },
  }[form.dataset.name] || {};
  const el = field && map[field] ? $(map[field]) : null;
  if (el) {
    if (el.tagName === 'INPUT' && el.type !== 'radio') el.setAttribute('aria-invalid', 'true');
    const options = el.closest('details');
    if (options) options.open = true;
    if (!el.closest('[hidden]')) el.focus();
  }
}

// The informational rows of the command line (verify --history/--registration, check-domain): groups
// (Key history, Domain age), each a labelled summary row, then one unlabelled row per finding.
// They never change a result.
function historyFacts(rows) {
  if (!rows?.length) return null;
  const groups = [];
  for (const row of rows) {
    if (row.label || !groups.length) groups.push([row]);
    else groups.at(-1).push(row);
  }
  const warn = row => row.level === 'warning' ? 'warn' : null;
  return facts(...groups.map(([summary, ...findings]) => fact(summary.label,
    h('span', { class: warn(summary), text: summary.value }),
    findings.map(f => h('small', { class: warn(f), text: f.value })))));
}

function savedList(files) {
  return h('ul', { class: 'saved-list' }, files.map(f => h('li', {},
    h('div', { class: 'file-chip-info' },
      h('span', { class: 'file-chip-name', text: f.name }),
      h('span', { class: 'file-chip-meta', text: f.size ? formatBytes(f.size) : 'Saved', title: f.path })),
    h('div', { class: 'saved-actions' },
      h('button', { type: 'button', class: 'small', onclick: () => reveal(f.path) }, 'Show in folder'),
      saveLink(f.id, f.downloadName || f.name, 'Save as…', { 'aria-label': `Save a copy of ${f.name}` })))));
}

async function reveal(path) {
  try { await api('/api/reveal', { path }); } catch (e) { toast(e.message); }
}

// ---------- tabs ----------

const TABS = ['verify', 'sign', 'keys'];
function selectTab(name, focus = false) {
  if (!TABS.includes(name)) name = 'verify';
  for (const t of TABS) {
    const tab = $(`tab-${t}`);
    const on = t === name;
    tab.setAttribute('aria-selected', String(on));
    tab.tabIndex = on ? 0 : -1;
    $(`panel-${t}`).hidden = !on;
    if (on && focus) tab.focus();
  }
  if (location.hash !== `#${name}`) history.replaceState(null, '', `${location.pathname}${location.search}#${name}`);
}

function wireTabs() {
  TABS.forEach((t, i) => {
    const tab = $(`tab-${t}`);
    tab.addEventListener('click', () => selectTab(t));
    tab.addEventListener('keydown', e => {
      let next = null;
      if (e.key === 'ArrowRight') next = TABS[(i + 1) % TABS.length];
      else if (e.key === 'ArrowLeft') next = TABS[(i + TABS.length - 1) % TABS.length];
      else if (e.key === 'Home') next = TABS[0];
      else if (e.key === 'End') next = TABS[TABS.length - 1];
      if (next) { e.preventDefault(); selectTab(next, true); }
    });
  });
  document.querySelector('.brand').addEventListener('click', e => { e.preventDefault(); selectTab('verify', true); });
  window.addEventListener('hashchange', () => selectTab(location.hash.slice(1)));
  selectTab(location.hash.slice(1) || 'verify');
}

// ---------- file pickers ----------

function makePicker(root, { purpose, describe, onSet, onClear, onDrop }) {
  const input = root.querySelector('input[type=file]');
  const btn = root.querySelector('.pick-btn');
  const chip = root.querySelector('.file-chip');
  const nameEl = chip.querySelector('.file-chip-name');
  const metaEl = chip.querySelector('.file-chip-meta');
  const state = { info: null };

  const show = (name, meta) => {
    root.classList.add('has-file');
    chip.hidden = false;
    nameEl.textContent = name;
    metaEl.replaceChildren(...[].concat(meta));
  };
  function set(info) {
    state.info = info;
    show(info.name, describe(info));
    onSet?.(info);
  }
  function clear() {
    state.info = null;
    root.classList.remove('has-file');
    chip.hidden = true;
    onClear?.();
  }
  async function take(file) {
    show(file.name, `${formatBytes(file.size)} · reading…`);
    try {
      set(await upload(file));
    } catch (e) {
      clear();
      toast(e.message);
    }
  }
  async function choose() {
    if (INFO.native) {
      btn.disabled = true;
      try {
        const r = await api('/api/pick', { purpose });
        if (!r.cancelled) set(r);
        return;
      } catch (e) {
        toast(e.message);
      } finally {
        btn.disabled = false;
      }
    }
    input.click();
  }
  btn.addEventListener('click', choose);
  input.addEventListener('change', async () => {
    const f = input.files?.[0];
    input.value = '';
    if (f) await take(f);
  });
  chip.querySelector('.chip-clear').addEventListener('click', () => { clear(); choose(); });
  const setDrag = on => root.classList.toggle('is-dragover', on);
  root.addEventListener('dragenter', e => { e.preventDefault(); setDrag(true); });
  root.addEventListener('dragover', e => { e.preventDefault(); setDrag(true); });
  root.addEventListener('dragleave', e => { if (!root.contains(e.relatedTarget)) setDrag(false); });
  root.addEventListener('drop', e => {
    e.preventDefault();
    setDrag(false);
    const files = Array.from(e.dataTransfer?.files ?? []);
    if (!files.length) return;
    if (onDrop) onDrop(files); else take(files[0]);
  });
  return { state, set, clear, take, choose };
}

function subPicker(prefix, purpose, changed) {
  const name = $(`${prefix}-name`);
  const help = name.textContent;
  const btn = $(`${prefix}-btn`);
  const remove = $(`${prefix}-clear`);
  const input = $(`${prefix}-input`);
  const state = { id: '', busy: false };
  const set = info => {
    state.id = info?.id || '';
    name.textContent = info ? info.name : help;
    name.classList.toggle('set', !!info);
    remove.hidden = !info;
    changed();
  };
  btn.addEventListener('click', async () => {
    if (INFO.native) {
      try {
        const r = await api('/api/pick', { purpose });
        if (!r.cancelled) set(r);
        return;
      } catch (e) { toast(e.message); }
    }
    input.click();
  });
  input.addEventListener('change', async () => {
    const f = input.files?.[0];
    input.value = '';
    if (!f) return;
    state.busy = btn.disabled = true;
    changed();
    try { set(await upload(f)); } catch (e) { toast(e.message); }
    finally { state.busy = btn.disabled = false; changed(); }
  });
  remove.addEventListener('click', () => { set(null); btn.focus(); });
  return state;
}

const isKeyName = name => /\.(pem|key)$/i.test(name);
const isSidecarName = name => /\.sdpp$/i.test(name);

// ---------- verify ----------


function wireVerify() {
  const form = $('verify-form');
  form.dataset.name = 'verify';
  const result = $('verify-result');
  const sidecarName = $('verify-sidecar-name');
  const sidecarHelp = sidecarName.innerHTML;
  const sidecarClear = $('verify-sidecar-clear');
  const sidecarInput = $('verify-sidecar-input');
  let sidecar = null;

  const showSidecar = () => {
    const auto = picker.state.info?.sidecar;
    if (sidecar) {
      sidecarName.textContent = sidecar.name;
      sidecarName.classList.add('set');
      sidecarClear.hidden = false;
    } else if (auto) {
      sidecarName.textContent = `${auto} (found next to the file)`;
      sidecarName.classList.add('set');
      sidecarClear.hidden = true;
    } else {
      sidecarName.innerHTML = sidecarHelp;
      sidecarName.classList.remove('set');
      sidecarClear.hidden = true;
    }
  };
  const setSidecar = info => {
    if (!info.isSidecar) toast(`${info.name} does not end in .sdpp; using it as the signature file anyway`);
    sidecar = info;
    if (picker.state.info) picker.set(picker.state.info);
    result.replaceChildren();
    showSidecar();
  };

  const picker = makePicker($('verify-drop'), {
    purpose: 'file',
    describe: info => {
      const parts = [`${formatBytes(info.size)} · ${info.format ? info.formatLabel : 'File'}`];
      if (info.signed === 'embedded') parts.push(' · ', h('span', { class: 'ok', text: 'signature inside' }));
      else if (info.sidecar) parts.push(' · ', h('span', { class: 'ok', text: `signature in ${info.sidecar}` }));
      else if (sidecar) parts.push(' · ', h('span', { class: 'ok', text: `signature in ${sidecar.name}` }));
      else parts.push(' · ', h('span', { text: 'no signature inside; add its .sdpp file if you have one' }));
      return parts;
    },
    onSet: () => { $('verify-publisher').checked = false; result.replaceChildren(); showSidecar(); },
    onClear: () => { result.replaceChildren(); showSidecar(); },
    onDrop: files => {
      const sc = files.find(f => isSidecarName(f.name));
      const main = files.find(f => f !== sc);
      if (main) picker.take(main);
      if (sc) upload(sc).then(setSidecar, e => toast(e.message));
    },
  });

  const expected = $('verify-expected');
  for (const input of form.querySelectorAll('[name=witness]')) input.addEventListener('change', () => result.replaceChildren());
  for (const id of ['verify-minimum', 'verify-local-dnssec', 'verify-publisher', 'verify-resolver', 'verify-history', 'verify-registration', 'verify-tsa']) {
    $(id).addEventListener('change', () => result.replaceChildren());
  }
  expected.addEventListener('input', () => result.replaceChildren());
  $('verify-sidecar-btn').addEventListener('click', async () => {
    if (INFO.native) {
      try {
        const r = await api('/api/pick', { purpose: 'sidecar' });
        if (!r.cancelled) setSidecar(r);
        return;
      } catch (e) { toast(e.message); }
    }
    sidecarInput.click();
  });
  sidecarInput.addEventListener('change', async () => {
    const f = sidecarInput.files?.[0];
    sidecarInput.value = '';
    if (f) { try { setSidecar(await upload(f)); } catch (e) { toast(e.message); } }
  });
  sidecarClear.addEventListener('click', () => {
    sidecar = null;
    if (picker.state.info) picker.set(picker.state.info);
    result.replaceChildren();
    showSidecar();
  });

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = $('verify-btn');
    if (!picker.state.info) {
      result.replaceChildren(card('other', 'Choose a file first', h('p', { class: 'verdict-reason', text: 'Drop a file above or click "Choose file…".' })));
      $('verify-file-btn').focus();
      return;
    }
    btn.disabled = true;
    result.replaceChildren(busyCard('Checking the signature, DNS and selected public records…'));
    expected.disabled = true;
    try {
      const selection = { file: picker.state.info.id, sidecar: sidecar?.id || '' };
      const r = await api('/api/verify', {
        expectedDomain: expected.value.trim(),
        localDnssec: $('verify-local-dnssec').checked,
        confirmPublisher: $('verify-publisher').checked,
        witnessIds: [...form.querySelectorAll('[name=witness]:checked')].map(i => i.value),
        minWitnesses: Number($('verify-minimum').value),
        ...selection,
        resolver: $('verify-resolver').value,
        tsaRoots: $('verify-tsa').checked ? 'public' : 'none',
        history: $('verify-history').checked,
        registration: $('verify-registration').checked,
      });
      result.replaceChildren(...renderVerify(r, selection));
    } catch (err) {
      result.replaceChildren(errorCard('Could not verify', err));
      markInvalid(form, err.field);
    } finally {
      expected.disabled = false;
      btn.disabled = false;
    }
  });
}

function whereText(r) {
  if (r.signature === 'embedded') return `Inside the file (${r.bindingLabel})`;
  if (r.signature === 'detached') return `In ${r.sidecarName || 'the .sdpp file'}`;
  if (r.signature === 'unreadable') return `Inside the file (${r.bindingLabel}), but it could not be read`;
  return 'None found';
}

// A field of the authority's name as the library writes it: "Common Name: X, Organization: Y", with
// "; " between the fields instead when a value contains a comma ("Organization: DigiCert, Inc.").
function dnField(dn, name) {
  const m = new RegExp(`(?:^|[;,] )${name}: (.+?)(?=[;,] (?:[A-Z][A-Za-z/ ]*|\\d+(?:\\.\\d+)+): |$)`).exec(dn || '');
  return m ? m[1] : null;
}

// -> "X (Y)"
function authorityName(dn) {
  const cn = dnField(dn, 'Common Name');
  const org = dnField(dn, 'Organization');
  if (!cn) return dn || 'unknown authority';
  return org && !cn.includes(org) ? `${cn} (${org})` : cn;
}

function timestampTrust(t) {
  const source = t.trust_version ? `${t.trust_source} ${t.trust_version}` : t.trust_source;
  return `${source}, anchor SHA-256 ${t.anchor_sha256}`;
}

function timestampFact(rec) {
  switch (rec.timeStatus) {
    case 'trusted':
      return fact('Timestamp', h('span', { class: 'badge good', text: 'Trusted' }), rec.trustedTime,
        h('small', { text: `by ${authorityName(rec.authority)}`, title: rec.authority }),
        h('small', { text: `accuracy: ${rec.accuracyMs == null ? 'unknown' : rec.accuracyMs + ' ms'}` }),
        ...(rec.proofs || []).map(p => h('small', {
          text: `${p.renewal ? 'Renewal' : 'Token'} ${p.token}: ${new Date(p.time * 1000).toISOString()} by ${authorityName(p.authority)}; ${timestampTrust(p)}`,
        })),
        ...(rec.timeWarnings || []).map(text => h('small', { text })),
        rec.renewedTime ? h('small', { text: `latest renewal ${rec.renewedTime} by ${authorityName(rec.renewedAuthority)}`, title: rec.renewedAuthority }) : null,
        rec.renewBefore ? h('small', { text: `renew before ${rec.renewBefore}` }) : null);
    case 'untrusted':
      return fact('Timestamp', h('span', { class: 'badge warn', text: 'Not trusted' }),
        h('small', { text: 'A timestamp is attached, but it does not validate against the trusted timestamp authorities.' }));
    case 'not checked':
      return fact('Timestamp', h('span', { class: 'badge plain', text: 'Not checked' }),
        h('small', { text: `${rec.tokens} timestamp${rec.tokens === 1 ? '' : 's'} attached; turn on timestamp checking in Options.` }));
    default:
      return fact('Timestamp', h('span', { class: 'badge plain', text: 'None' }),
        h('small', { text: 'No trusted timestamp; the signing time is the signer\'s own claim.' }));
  }
}

function evidenceAction(selection, rec, record, renew) {
  const label = renew ? 'Renew verification evidence' : 'Preserve verification evidence';
  const button = h('button', { type: 'button', class: 'button', text: label });
  const status = h('p', { role: 'status' });
  button.addEventListener('click', async () => {
    button.disabled = true;
    status.textContent = 'Requesting trusted time…';
    try {
      const result = await api('/api/verification-evidence', { ...selection, line: rec.record, record, renew, confirm: true });
      status.replaceChildren(saveLink(result.id, result.name, `Save ${result.name} with evidence`),
        ` Renew before ${result.renewBefore}.`);
    } catch (err) {
      status.textContent = `Evidence not added: ${err.message}. Your copy is unchanged.`;
      button.disabled = false;
    }
  });
  return h('div', {}, h('p', { class: 'hint', text:
    (renew ? 'Renewal keeps the original timestamp. ' : 'Cloudflare receives the public selector name and your IP. Evidence dates preservation, not signing. ') +
    'Continuing sends a hash and nonce to a timestamp authority, which sees your IP. Your files stay on this device.' }), button, status);
}

function renderVerify(r, selection) {
  const many = r.records.length > 1;
  const cards = r.records.map((rec, i) => {
    const state = r.summary.states[i];
    const title = (state === 'Verified' || state === rec.status ? rec.status : `${state} - ${rec.status}`) +
      (many ? ` · signature ${i + 1} of ${r.records.length}` : '');
    const domain = rec.domain ? h('span', { class: 'verdict-domain', text: rec.displayDomain }) : null;
    let headline, reason, extra = null;
    switch (rec.status) {
      case 'Verified (DNSSEC)':
        headline = ['Signature verified for ', domain];
        reason = `The signature is valid, and ${rec.domain}'s DNSSEC-protected DNS confirms the signing key is theirs.`;
        break;
      case 'Verified (DNS, 3 resolvers)':
      case 'Verified (DNS + public record)':
        headline = ['Signature verified for ', domain];
        reason = rec.reason;
        break;
      case 'Verified (DNS + HTTPS)':
        headline = ['Signature verified for ', domain];
        reason = `The signature is valid, and ${rec.domain} confirms the signing key both in DNS and on its website (HTTPS).`;
        break;
      case 'Revoked':
        headline = [domain || 'The publisher', ' revoked this key'];
        reason = rec.reason;
        break;
      case 'Invalid':
        headline = 'Do not trust this signature';
        reason = rec.reason;
        break;
      case 'Unsigned':
        headline = 'No SDPP signature found';
        reason = r.signature === 'none'
          ? 'This file has no signature inside it, and no .sdpp signature file was found or added. If you received a .sdpp file with it, add it above.'
          : rec.reason;
        break;
      default:
        headline = domain ? ['Could not confirm ', domain] : 'Could not check this signature';
        reason = rec.reason;
        if (rec.offlineValid) {
          extra = h('p', { class: 'note' }, 'The signature itself is intact and matches the key inside it, but ',
            rec.domain || 'the domain', ' did not confirm that key, so who signed it is not proven yet. ',
            rec.reason.includes('Publisher HTTPS is off') ? 'Use Options to allow publisher HTTPS only if you accept this disclosure.' : 'Check the reported reason before retrying.');
        }
    }
    const rows = rec.status === 'Unsigned' ? [fact('File', r.name)] : [
      rec.domain && fact(rec.kind === 'verified' ? 'Signed by' : 'Claimed domain', rec.domain, h('small', { text: `key "${rec.selector}"` })),
      rec.timeText && fact('Signed on', rec.timeText, h('small', { text: 'as stated by the signer' })),
      rec.domain && timestampFact(rec),
      publicRecord(rec),
      fact('Signature', whereText(r)),
      fact('File', r.name),
    ];
    const more = [
      rec.record ? { label: 'Offline check', value: rec.offlineValid ? 'The signature matches the public key it carries' : (rec.offlineReason || 'Failed') } : null,
      { label: 'First resolver', value: r.resolver },
      r.summary.dnssec_validation ? { label: 'DNSSEC validation', value: r.summary.dnssec_validation } : null,
      { label: 'Lookups', value: `${r.keyLookups} DNS, ${r.httpsLookups} HTTPS` },
    ].filter(Boolean);
    const details = h('details', { class: 'details' }, h('summary', { text: 'Details' }),
      h('dl', {}, [...(rec.details || []), ...more].map(d => h('div', {}, h('dt', { text: d.label }), h('dd', { text: d.value })))),
      rec.record ? h('pre', { text: rec.record }) : null);
    const canAdd = rec.offlineValid && rec.record && !r.domainMismatch && rec.tokens < 4;
    const preserve = canAdd && rec.status === 'Verified (DNSSEC)' && !rec.record.includes('; dns=');
    const renew = canAdd && rec.timeStatus === 'trusted' && rec.proofs?.at(-1)?.token === rec.tokens;
    return card(rec.kind, title, h('p', { class: 'verdict-headline' }, headline),
      h('p', { class: 'verdict-reason', text: reason }), extra, facts(...rows), historyFacts(rec.history), details,
      preserve && evidenceAction(selection, rec, i + 1, false), renew && evidenceAction(selection, rec, i + 1, true));
  });
  if (many) cards.unshift(h('p', { class: 'note', text: (r.summary.mixed_results ? 'Mixed results: ' : '') + r.summary.domains.map(group =>
    `${group.domain || 'Unidentified'}: ${group.records.map(i => r.records[i].status).join(', ')}`).join('; ') }));
  if (r.domainMismatch) cards.unshift(card('invalid', 'Signing domain mismatch',
    h('p', { class: 'verdict-headline', text: r.summary.expected_domain_present
      ? `Not all signatures are from ${r.expectedDomain}. Do not accept this file as a match.`
      : `No record from the expected domain: ${r.expectedDomain}.` })));
  if (r.historyNote) cards.push(h('p', { class: 'note', text: r.historyNote }));
  return cards;
}

// ---------- sign ----------

let signKeyPicker;

function wireSign() {
  const form = $('sign-form');
  form.dataset.name = 'sign';
  const result = $('sign-result');
  const embed = $('sign-embed');
  const passWrap = $('sign-pass-wrap');
  const selector = $('sign-selector');
  let autoSelector = '';
  const clear = () => result.replaceChildren();

  let described;
  const describeFile = info => {
    if (info !== described) {
      described = info;
      if (['js', 'css', 'json'].includes(info.format)) embed.checked = false;
    }
    const parts = [`${formatBytes(info.size)} · `];
    if (info.format && embed.checked) {
      parts.push(h('span', { class: 'ok', text: `${info.formatLabel}: signature goes inside the file` }));
    } else {
      parts.push(h('span', { text: 'Signature goes in a separate .sdpp file' }));
    }
    if (info.signed === 'embedded') parts.push(' · already signed; your signature is added');
    if (info.path) parts.push(h('br'), h('span', { text: `Saved next to the original in ${info.path.replace(/[\\/][^\\/]*$/, '')}` }));
    return parts;
  };
  const filePicker = makePicker($('sign-drop'), {
    purpose: 'file',
    describe: describeFile,
    onSet: clear,
    onClear: clear,
    onDrop: files => {
      const key = files.find(f => isKeyName(f.name));
      const main = files.find(f => f !== key);
      if (main) filePicker.take(main);
      if (key) signKeyPicker.take(key);
    },
  });
  embed.addEventListener('change', () => {
    clear();
    if (filePicker.state.info) filePicker.set(filePicker.state.info);
  });

  signKeyPicker = makePicker($('sign-key'), {
    purpose: 'key',
    describe: info => {
      if (!info.isKey) return h('span', { class: 'warn', text: 'This does not look like a private key file (.pem)' });
      const where = info.path ? ` · in ${info.path.replace(/[\\/][^\\/]*$/, '')}` : '';
      return info.encrypted ? `Protected with a passphrase${where}` : `Unencrypted key file${where}`;
    },
    onSet: info => {
      clear();
      passWrap.hidden = !info.encrypted;
      if (info.selector && (!selector.value.trim() || selector.value.trim() === autoSelector)) {
        selector.value = autoSelector = info.selector;
      }
      if (info.encrypted) $('sign-pass').focus();
    },
    onClear: () => { clear(); passWrap.hidden = true; $('sign-pass').value = ''; },
  });

  const what = () => form.querySelector('input[name=sign-what]:checked').value;
  form.querySelectorAll('input[name=sign-what]').forEach(r => r.addEventListener('change', () => {
    const folder = what() === 'folder';
    $('sign-file-area').hidden = folder;
    $('sign-folder-area').hidden = !folder;
    $('sign-step1-label').textContent = folder ? 'Folder to sign' : 'File to sign';
    $('sign-btn').textContent = folder ? 'Sign folder' : 'Sign file';
    $('sign-source-wrap').hidden = folder;
    clear();
  }));
  $('sign-folder-btn').addEventListener('click', async () => {
    if (!INFO.native) { toast('Type or paste the folder path'); $('sign-folder').focus(); return; }
    try {
      const r = await api('/api/pick', { purpose: 'folder' });
      if (!r.cancelled) { $('sign-folder').value = r.path; clear(); }
    } catch (e) { toast(e.message); }
  });
  const historyFile = subPicker('sign-history', 'history', clear);

  $('sign-ts').addEventListener('change', () => {
    $('sign-dns').disabled = !$('sign-ts').checked;
    clear();
  });
  $('sign-dns').addEventListener('change', clear);
  $('goto-keys').addEventListener('click', e => { e.preventDefault(); selectTab('keys', true); });
  for (const id of ['sign-pass', 'sign-domain', 'sign-selector', 'sign-folder', 'sign-source', 'sign-tsa']) {
    $(id).addEventListener('input', () => { $(id).removeAttribute('aria-invalid'); });
  }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = $('sign-btn');
    const folder = what() === 'folder';
    const body = {
      file: filePicker.state.info?.id || '',
      key: signKeyPicker.state.info?.id || '',
      passphrase: $('sign-pass').value,
      domain: $('sign-domain').value,
      selector: selector.value,
      embed: embed.checked,
      timestamp: $('sign-ts').checked,
      noDnsEvidence: !$('sign-dns').checked,
      tsaUrl: $('sign-tsa').value,
      source: $('sign-source').value,
      folder: $('sign-folder').value,
      history: historyFile.id,
    };
    btn.disabled = true;
    const busy = folder
      ? (body.timestamp ? 'Signing the folder and adding trusted timestamps…' : 'Signing the folder…')
      : (body.timestamp ? 'Signing and adding a trusted timestamp…' : 'Signing…');
    result.replaceChildren(busyCard(busy));
    try {
      const r = await api(folder ? '/api/sign-folder' : '/api/sign', body);
      result.replaceChildren(folder ? renderFolder(r) : renderSigned(r, filePicker.state.info));
    } catch (err) {
      result.replaceChildren(errorCard(folder ? 'Folder not signed' : 'Not signed', err));
      markInvalid(form, err.field);
      if (err.field === 'passphrase') passWrap.hidden = false;
    } finally {
      btn.disabled = false;
    }
  });
}

function domainCaveat(r) {
  return h('p', { class: 'note' }, 'Verifiers show "Verified" once ', h('code', { text: r.dnsName }),
    ' publishes the record of this key. ',
    h('a', { href: '#keys', onclick: e => { e.preventDefault(); openCheckMode(r.domain, r.selector); selectTab('keys', true); $('check-btn').focus(); } }, 'Check your domain'), '.');
}

function stampFact(t) {
  return fact('Timestamp', h('span', { class: 'badge good', text: 'Trusted' }), t.text,
    h('small', { text: `by ${t.authority}; ${timestampTrust(t)}${t.dnsEvidence ? '; includes jointly timestamped DNSSEC evidence' : ''}`, title: t.url }));
}

function renderSigned(r, info) {
  const embedded = r.mode === 'embedded';
  const title = embedded ? 'Signed. Your file is ready (1 file).' : 'Signed. Keep these 2 files together.';
  const sidecar = r.files.find(f => f.role === 'sidecar');
  const reason = embedded
    ? `The signature is inside this ${r.formatLabel}. Check it in the intended application before sharing. Anyone can verify it with SDPP.`
    : `${info && !info.format ? 'This file type cannot carry a signature inside it, so ' : 'Your file is unchanged; '}the signature is in ${sidecar?.name}. Send both files to your intended recipients.`;
  const where = r.nextToOriginal ? `Saved next to the original, in ${r.folder}:` : `Saved in ${r.folder}:`;
  const notes = [];
  if (r.updatedSidecar) notes.push(h('p', { class: 'note', text: `${sidecar?.name} already existed; your signature was added to it.` }));
  for (const w of r.warnings) notes.push(h('p', { class: 'note warn', text: w }));
  let timestamp;
  if (r.timestamp) timestamp = stampFact(r.timestamp);
  else if (r.timestampRequested) timestamp = fact('Timestamp', h('span', { class: 'badge warn', text: 'Not added' }), h('small', { text: 'The signature is valid without one; see the note above.' }));
  else timestamp = fact('Timestamp', h('span', { class: 'badge plain', text: 'None' }), h('small', { text: 'Not requested: the signing time is only your own claim.' }));
  return card('verified', title,
    h('p', { class: 'verdict-reason', text: reason }),
    h('p', { class: 'hint', text: where }),
    savedList(r.files),
    ...notes,
    facts(
      fact('Signed by', r.domain, h('small', { text: `key "${r.selector}"` })),
      fact('Algorithm', r.algorithmLabel),
      fact('Covers', `${r.signedBytes.toLocaleString('en-US')} bytes (SHA-512)`),
      timestamp,
      fact('Signatures', `${r.recordCount} in this ${embedded ? 'file' : '.sdpp file'}`),
      r.keyHistory && fact('Key history', r.keyHistory),
    ),
    domainCaveat(r),
    h('details', { class: 'details' }, h('summary', { text: 'Show the signature record' }), h('pre', { id: 'sign-record', text: r.records })));
}

function renderFolder(r) {
  const n = r.written.length;
  const rel = p => p.startsWith(r.folder) ? p.slice(r.folder.length).replace(/^[\\/]/, '') : p;
  const rows = r.files.map(f => h('li', {}, rel(f.path),
    f.timestamp ? h('span', { class: 'muted', text: ` · ${f.timestamp.dnsEvidence ? 'DNSSEC evidence and ' : ''}timestamp ${f.timestamp.text} by ${f.timestamp.authority}; ${timestampTrust(f.timestamp)}` }) : null));
  const body = [];
  if (r.error) body.push(h('p', { class: 'note warn', text: `Stopped early: ${r.error}` }));
  for (const w of r.warnings) body.push(h('p', { class: 'note warn', text: w }));
  if (n === 0 && !r.error) {
    return card('other', 'Nothing to sign', h('p', { class: 'verdict-headline', text: 'Every file is already signed by you.' }),
      h('p', { class: 'verdict-reason', text: `No file in ${r.folder} needed a new signature from ${r.domain}.` }), ...body);
  }
  const stamps = r.timestampRequested
    ? `${r.timestamped} of ${n} signed file${n === 1 ? '' : 's'} got a trusted timestamp`
    : 'Not requested';
  return card(r.error ? 'other' : 'verified', r.error ? 'Partly signed' : 'Folder signed',
    h('p', { class: 'verdict-headline' }, `Signed ${n} file${n === 1 ? '' : 's'} as `, h('span', { class: 'verdict-domain', text: r.domain })),
    h('p', { class: 'verdict-reason', text: r.detached
      ? `In ${r.folder}. Every file has a .sdpp signature file next to it.`
      : `In ${r.folder}. Supported files carry the signature inside; others have a .sdpp file next to them.` }),
    ...body,
    facts(fact('Algorithm', r.algorithmLabel), fact('Timestamps', stamps), r.keyHistory && fact('Key history', r.keyHistory)),
    h('details', { class: 'details', open: n <= 12 }, h('summary', { text: `Written files (${n})` }), h('ul', { class: 'folder-list' }, rows)));
}

// ---------- keys ----------

let wizState = null;
let wizStep = 1;
let wizHostSnippet = '';
let wizExistingPicker;

function setKeysMode(mode) {
  for (const name of ['wizard', 'check', 'publish', 'witness']) {
    $(`keys-mode-${name}`).checked = mode === name;
    $(`keys-${name}-area`).hidden = mode !== name;
  }
  if (mode === 'publish' && !$('publish-domain').value) {
    $('publish-domain').value = $('ck-domain').value || $('kg-domain').value;
  }
  if (mode === 'witness' && !$('witness-domain').value) {
    $('witness-domain').value = $('ck-domain').value || $('kg-domain').value;
    $('witness-selector').value = $('ck-selector').value || $('kg-selector').value;
  }
}

function prefillCheck(domain, selector) {
  $('ck-domain').value = domain || '';
  $('ck-selector').value = selector || '';
  $('check-result').replaceChildren();
}

function openCheckMode(domain, selector) {
  prefillCheck(domain, selector);
  setKeysMode('check');
}

function openWitnessMode({ domain, selector }) {
  $('witness-domain').value = domain;
  $('witness-selector').value = selector;
  $('witness-pointer').value = '';
  $('witness-confirm').checked = false;
  $('witness-result').replaceChildren();
  setKeysMode('witness');
}

function suggestedDnsHost(domain, selector) {
  const fullHost = `${selector}._sdpp.${domain}`;
  const parts = domain.split('.');
  if (parts.length <= 2) {
    return {
      shortHost: `${selector}._sdpp`,
      fullHost,
      hint: `Most DNS providers (GoDaddy, Cloudflare, Namecheap) add .${domain} automatically.`,
    };
  }
  const sub = parts.slice(0, -2).join('.');
  const root = parts.slice(-2).join('.');
  return {
    shortHost: `${selector}._sdpp.${sub}`,
    fullHost,
    hint: `Use ${selector}._sdpp.${sub} if your DNS zone is ${root}, or ${selector}._sdpp if your DNS zone is ${domain}.`,
  };
}

function wizHostGuide(host, domain, selector) {
  const txtPath = `.well-known/sdpp/${selector}.txt`;
  const pubPath = `.well-known/sdpp/${selector}.pub`;
  switch (host) {
    case 'static':
      return { note: `For witnesses, put ${txtPath} in your published site folder. ${pubPath} is optional. On GitHub Pages, make sure an empty .nojekyll file sits at your site root (otherwise Jekyll skips dot-folders).` };
    case 'cf-netlify':
      return {
        note: 'Place any public files under .well-known/sdpp/ in your output folder, and add a _headers file at the site root:',
        title: '_headers (site root)',
        snippet: '/.well-known/sdpp/*\n  Content-Type: text/plain; charset=utf-8\n  Access-Control-Allow-Origin: *',
      };
    case 'azure':
      return {
        note: 'Place any public files under .well-known/sdpp/ in your output folder, and add this route to staticwebapp.config.json:',
        title: 'staticwebapp.config.json',
        snippet: JSON.stringify({ routes: [{ route: '/.well-known/sdpp/*', headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Access-Control-Allow-Origin': '*' } }] }, null, 2),
      };
    case 'nginx':
      return {
        note: `Place any public files under .well-known/sdpp/ in your web root and add this block to your ${domain} server config:`,
        title: 'nginx',
        snippet: 'location ^~ /.well-known/sdpp/ {\n  default_type text/plain;\n  add_header Access-Control-Allow-Origin "*" always;\n}',
      };
    case 'apache':
      return {
        note: 'Upload any public files to .well-known/sdpp/ in your document root, and add a .htaccess file inside .well-known/sdpp/:',
        title: '.well-known/sdpp/.htaccess',
        snippet: 'ForceType text/plain\nHeader set Access-Control-Allow-Origin "*"',
      };
    case 'caddy':
      return {
        note: `Place any public files under .well-known/sdpp/ in your site root and add this matcher to your ${domain} block:`,
        title: 'Caddyfile',
        snippet: 'handle /.well-known/sdpp/* {\n  header Content-Type "text/plain; charset=utf-8"\n  header Access-Control-Allow-Origin "*"\n  file_server\n}',
      };
    default:
      return { note: `For witnesses publish ${txtPath}. ${pubPath} is optional.` };
  }
}

function useKeyForSigning(r) {
  const encrypted = r.encrypted !== false;
  signKeyPicker.set({ id: r.keyId, name: r.keyName, path: r.path, isKey: true, encrypted, selector: r.selector, size: 0 });
  $('sign-domain').value = r.domain;
  $('sign-selector').value = r.selector;
  selectTab('sign', true);
  if (encrypted) $('sign-pass').focus();
}

function wizUpdateStepper() {
  for (const s of [1, 2, 3, 4]) {
    const btn = $(`wiz-nav-${s}`);
    const panel = $(`wiz-step-${s}`);
    const active = s === wizStep;
    const done = wizState !== null && (s < wizStep || (s === 3 && wizState.dnsMatched));
    btn.disabled = s > 1 && wizState === null;
    btn.dataset.done = done ? 'true' : 'false';
    if (active) btn.setAttribute('aria-current', 'step');
    else btn.removeAttribute('aria-current');
    panel.hidden = !active;
  }
}

function wizRefreshHostGuide() {
  if (!wizState) return;
  const g = wizHostGuide($('wiz-4-host').value, wizState.r.domain, wizState.r.selector);
  $('wiz-4-host-note').textContent = g.note;
  const wrap = $('wiz-4-host-code-wrap');
  if (g.snippet) {
    wizHostSnippet = g.snippet;
    $('wiz-4-host-code-title').textContent = g.title || 'Config';
    $('wiz-4-host-code').textContent = g.snippet;
    wrap.hidden = false;
  } else {
    wizHostSnippet = '';
    wrap.hidden = true;
  }
}

function wizPopulateOutputs() {
  if (!wizState) return;
  const r = wizState.r;
  const { shortHost, fullHost, hint } = suggestedDnsHost(r.domain, r.selector);

  // Step 2: DNS values
  $('wiz-domain-label').textContent = r.domain;
  $('wiz-host-short').textContent = shortHost;
  $('wiz-host-hint').textContent = hint;
  $('wiz-txt-val').textContent = r.txt;
  $('wiz-host-full').textContent = fullHost;
  $('wiz-tip-gd').textContent = shortHost;
  $('wiz-tip-cf').textContent = shortHost;
  $('wiz-tip-nc').textContent = shortHost;
  $('wiz-zone-line').textContent = r.zoneLine;

  // Step 3 header
  $('wiz-dns-owner').textContent = r.dnsName;

  // Step 4: Website files
  const dnssec = wizState.dnsState === 'secure' && wizState.dnsMatched;
  $('wiz-4-dnssec').hidden = !dnssec;
  $('wiz-4-unsigned').hidden = dnssec;
  $('wiz-4-dnssec-pub').textContent = `${r.selector}.pub`;
  const intro = $('wiz-4-intro');
  if (dnssec) {
    intro.replaceChildren('Your DNS is protected by DNSSEC. If you also want audit tools to find your public key, place ',
      h('code', { text: `${r.selector}.pub` }), ' inside ', h('code', { text: '.well-known/sdpp/' }), ':');
  } else {
    intro.replaceChildren('For unsigned DNS, publish your signed history and ',
      h('code', { text: `${r.selector}.txt` }), ' in ', h('code', { text: '.well-known/sdpp/' }),
      ' at the root of your website. The .pub file is optional.');
  }
  const txtNote = dnssec ? 'optional (DNSSEC is active)' : 'required for unsigned DNS';
  $('wiz-4-tree').textContent =
    `your-website-root/\n` +
    `└── .well-known/\n` +
    `    └── sdpp/\n` +
    (dnssec ? '' : `        ├── history/entries.txt   (signed key history)\n`) +
    `        ├── ${r.selector}.txt   (${txtNote})\n` +
    `        └── ${r.selector}.pub   (optional public key)`;

  const httpsFile = r.files.find(f => f.role === 'record');
  const pubFile = r.files.find(f => f.role === 'public');
  const filesWrap = $('wiz-4-files');
  const lineBox = publishedFile('https-file', r.httpsUrl, httpsFile,
    h('button', { type: 'button', class: 'copy-btn', onclick: () => copyText(r.httpsBody, 'Key record line') }, 'Copy'));
  lineBox.append(h('pre', { text: r.httpsBody }));
  const pubBox = publishedFile('pub-file', r.pubUrl, pubFile,
    h('button', { type: 'button', class: 'copy-btn', onclick: () => copyText(r.pubBody, 'Public key') }, 'Copy'));
  filesWrap.replaceChildren(lineBox, pubBox);

  $('wiz-rev-url').textContent = r.httpsUrl;
  $('wiz-rev-line').textContent = r.revocation;
  wizRefreshHostGuide();
}

function wizGo(step, focusHeading = true) {
  if (step > 1 && !wizState) return;
  wizStep = step;
  wizPopulateOutputs();
  wizUpdateStepper();
  if (focusHeading) $(`wiz-h${step}`).focus();
  if (step === 3) void wizRunDnsCheck();
}

async function wizRunDnsCheck() {
  if (!wizState) return;
  const current = wizState;
  const btn = $('wiz-3-recheck');
  const out = $('wiz-dns-result');
  const nextBtn = $('wiz-3-next');
  btn.disabled = true;
  current.dnsState = 'unknown';
  current.dnsMatched = false;
  $('wiz-verify-result').replaceChildren();
  out.replaceChildren(busyCard(`Checking DNS for ${current.r.dnsName}…`));
  try {
    const chk = await api('/api/check-domain', {
      domain: current.r.domain, selector: current.r.selector, resolver: $('verify-resolver').value, dnsOnly: true,
    });
    if (wizState !== current) return;
    current.dnsState = chk.dns.state || 'unknown';
    current.dnsMatched = false;
    const { shortHost } = suggestedDnsHost(current.r.domain, current.r.selector);

    if (!chk.dns.state) {
      out.replaceChildren(card('invalid', 'Could not establish DNS agreement',
        h('p', { class: 'verdict-reason', text: chk.dns.summary })));
      nextBtn.textContent = 'Continue to website files →';
    } else if (!chk.dns.record) {
      out.replaceChildren(card('other', 'Not visible in DNS yet',
        h('p', { class: 'verdict-reason', text: `No TXT record was found at ${current.r.dnsName} yet. New DNS records usually take 1–5 minutes to appear.` }),
        h('p', { class: 'note' }, 'Double-check that your DNS Name is ', h('code', { text: shortHost }),
          ' (not ', h('code', { text: `${shortHost}.${current.r.domain}` }), ' twice), then click Check DNS again.')));
      nextBtn.textContent = 'Continue to website files anyway →';
    } else if (chk.dns.state === 'indeterminate') {
      out.replaceChildren(card('invalid', 'DNSSEC validation problem',
        h('p', { class: 'verdict-reason', text: chk.dns.summary })));
      nextBtn.textContent = 'Continue to website files →';
    } else if (chk.dns.record !== current.r.txt) {
      out.replaceChildren(card('invalid', 'DNS record does not match this key',
        h('p', { class: 'verdict-reason', text: 'A TXT record exists at this name, but its value is different from the key in Step 1.' }),
        h('details', { class: 'details', open: true }, h('summary', { text: 'Compare expected vs found' }),
          h('pre', { text: `Expected:\n${current.r.txt}\n\nFound in DNS:\n${chk.dns.record}` }))));
      nextBtn.textContent = 'Continue to website files anyway →';
    } else if (chk.dns.state === 'secure') {
      current.dnsMatched = true;
      out.replaceChildren(card('verified', 'DNS verified (DNSSEC) — your domain is ready!',
        h('p', { class: 'verdict-reason', text: `Your TXT record matches your key and is protected by DNSSEC. You do not need to upload website files (Step 4 is optional if you want to publish ${current.r.selector}.pub too).` })));
      nextBtn.textContent = 'Next: Finish & optional file →';
    } else {
      current.dnsMatched = true;
      out.replaceChildren(card('verified', 'DNS record found and matches your key!',
        h('p', { class: 'verdict-reason', text: `Three resolvers agree for ${current.r.domain}. To finish unsigned DNS setup, publish the matching .txt and signed history, then confirm a witness capture.` })));
      nextBtn.textContent = 'Next: Finish setup →';
    }
    wizPopulateOutputs();
    wizUpdateStepper();
  } catch (err) {
    if (wizState !== current) return;
    out.replaceChildren(errorCard('Could not check DNS', err));
    nextBtn.textContent = 'Continue to website files anyway →';
  } finally {
    btn.disabled = false;
  }
}

async function wizRunFinalVerify() {
  if (!wizState) return;
  const current = wizState;
  const btn = $('wiz-verify-btn');
  const witnesses = $('wiz-witnesses');
  const out = $('wiz-verify-result');
  btn.disabled = witnesses.disabled = true;
  out.replaceChildren(busyCard(`Checking setup for ${current.r.domain}…`));
  try {
    const chk = await api('/api/check-domain', {
      domain: current.r.domain, selector: current.r.selector, resolver: $('verify-resolver').value,
      noWitness: !witnesses.checked,
    });
    if (wizState !== current) return;
    const matches = chk.dns.record === current.r.txt;
    current.dnsState = chk.dns.state || 'unknown';
    current.dnsMatched = matches && ['secure', 'insecure'].includes(current.dnsState);
    wizPopulateOutputs();
    if (chk.ready && matches) {
      out.replaceChildren(card('verified', `All set! ${current.r.domain} is ready.`,
        h('p', { class: 'verdict-headline' }, 'Signatures from ', h('span', { class: 'verdict-domain', text: current.r.domain }), ' will verify'),
        h('p', { class: 'verdict-reason', text: chk.summary }),
        facts(
          fact('DNS record', levelBadge(chk.dns.level), h('code', { text: chk.dns.name }), h('small', { text: chk.dns.summary })),
          fact('HTTPS line', levelBadge(chk.https.level), h('code', { text: chk.https.url }), h('small', { text: chk.https.summary })),
          fact('Public key', levelBadge(chk.pub.level), h('code', { text: chk.pub.url }), h('small', { text: chk.pub.summary })),
          publicRecord(chk),
        ),
        h('div', { class: 'actions' },
          h('button', { type: 'button', onclick: () => openWitnessMode(current.r) }, 'Save key record'),
          h('button', { type: 'button', class: 'primary', onclick: () => useKeyForSigning(current.r) }, 'Sign a file with this key →'))));
    } else if (chk.dns.level === 'ok' && !matches) {
      out.replaceChildren(card('invalid', 'Different key is live',
        h('p', { class: 'verdict-reason', text: 'The published DNS record points to a different key than the one in Step 1.' }),
        renderCheck(chk)));
    } else {
      out.replaceChildren(renderCheck(chk));
    }
  } catch (err) {
    if (wizState !== current) return;
    out.replaceChildren(errorCard('Could not check setup', err));
  } finally {
    btn.disabled = witnesses.disabled = false;
  }
}

async function wizExportToFolder(folder) {
  if (!wizState) return;
  const r = wizState.r;
  const httpsFile = r.files.find(f => f.role === 'record');
  const pubFile = r.files.find(f => f.role === 'public');
  const out = $('wiz-export-result');
  out.replaceChildren(busyCard('Saving website files…'));
  try {
    const res = await api('/api/export-web-files', {
      folder, selector: r.selector, txtId: httpsFile.id, pubId: pubFile.id,
    });
    out.replaceChildren(card('verified', 'Website files saved',
      h('p', { class: 'verdict-reason', text: `Saved in ${res.dir}. For unsigned DNS, also publish your signed history and confirm a witness capture before signing.` }),
      savedList(res.files)));
  } catch (err) {
    out.replaceChildren(errorCard('Could not save website files', err));
  }
}

async function runCheck() {
  const btn = $('check-btn');
  const witnesses = $('ck-witnesses');
  const out = $('check-result');
  btn.disabled = witnesses.disabled = true;
  out.replaceChildren(busyCard('Looking up your domain…'));
  try {
    const r = await api('/api/check-domain', {
      domain: $('ck-domain').value, selector: $('ck-selector').value, resolver: $('verify-resolver').value,
      noWitness: !witnesses.checked,
    });
    out.replaceChildren(renderCheck(r));
  } catch (err) {
    out.replaceChildren(errorCard('Could not check', err));
    markInvalid($('check-form'), err.field);
  } finally {
    btn.disabled = witnesses.disabled = false;
  }
}

function wireKeys() {
  const form = $('keygen-form');
  form.dataset.name = 'keygen';
  const result = $('keygen-result');
  $('kg-dir').textContent = INFO.keysDir || 'your sdpp-keys folder';
  if (INFO.native) {
    $('wiz-export-folder').hidden = true;
    $('wiz-export-go').hidden = true;
  } else {
    $('wiz-export-pick').hidden = true;
  }

  document.querySelectorAll('input[name=keys-mode]').forEach(r => r.addEventListener('change', () => setKeysMode(r.value)));

  for (const id of ['kg-domain', 'kg-selector', 'kg-pass', 'kg-pass2', 'ck-domain', 'ck-selector']) {
    $(id).addEventListener('input', () => $(id).removeAttribute('aria-invalid'));
  }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = $('keygen-btn');
    if ($('kg-pass').value !== $('kg-pass2').value) {
      result.replaceChildren(errorCard('Key not created', new Error('The two passphrases do not match.')));
      $('kg-pass2').setAttribute('aria-invalid', 'true');
      $('kg-pass2').focus();
      return;
    }
    btn.disabled = true;
    result.replaceChildren(busyCard('Creating and encrypting your key…'));
    try {
      const r = await api('/api/keygen', {
        domain: $('kg-domain').value, selector: $('kg-selector').value,
        alg: form.querySelector('input[name=kg-alg]:checked').value, passphrase: $('kg-pass').value,
      });
      $('kg-pass').value = $('kg-pass2').value = '';
      wizState = { r, dnsState: 'unknown', dnsMatched: false };
      $('wiz-dns-result').replaceChildren();
      $('wiz-export-result').replaceChildren();
      $('wiz-verify-result').replaceChildren();
      result.replaceChildren(renderStep1Created(r));
      prefillCheck(r.domain, r.selector);
      wizPopulateOutputs();
      wizUpdateStepper();
    } catch (err) {
      result.replaceChildren(errorCard('Key not created', err));
      markInvalid(form, err.field);
    } finally {
      btn.disabled = false;
    }
  });

  wizExistingPicker = makePicker($('wiz-existing-key'), {
    purpose: 'key',
    describe: info => info.isKey ? (info.encrypted ? 'Encrypted key file' : 'Unencrypted key file') : 'Not a private key (.pem)',
    onSet: info => {
      $('wiz-existing-pass-wrap').hidden = !info.encrypted;
      if (info.selector && (!$('kg-selector').value.trim() || $('kg-selector').value.trim() === 'press1')) {
        $('kg-selector').value = info.selector;
      }
      if (info.encrypted) $('wiz-existing-pass').focus();
    },
    onClear: () => { $('wiz-existing-pass-wrap').hidden = true; $('wiz-existing-pass').value = ''; },
  });

  $('wiz-existing-btn').addEventListener('click', async () => {
    const info = wizExistingPicker.state.info;
    if (!info) { result.replaceChildren(errorCard('Choose a key file', new Error('Choose your existing .pem private key file first.'))); return; }
    const btn = $('wiz-existing-btn');
    btn.disabled = true;
    result.replaceChildren(busyCard('Reading your key…'));
    try {
      const r = await api('/api/load-key', {
        key: info.id, passphrase: $('wiz-existing-pass').value,
        domain: $('kg-domain').value, selector: $('kg-selector').value,
      });
      $('wiz-existing-pass').value = '';
      $('wiz-existing-box').open = false;
      wizState = { r, dnsState: 'unknown', dnsMatched: false };
      $('wiz-dns-result').replaceChildren();
      $('wiz-export-result').replaceChildren();
      $('wiz-verify-result').replaceChildren();
      result.replaceChildren();
      prefillCheck(r.domain, r.selector);
      wizGo(2);
    } catch (err) {
      result.replaceChildren(errorCard('Could not load key', err));
    } finally {
      btn.disabled = false;
    }
  });

  // Step 2 copy & navigation
  $('wiz-copy-short').addEventListener('click', () => copyText($('wiz-host-short').textContent, 'Record name'));
  $('wiz-copy-val').addEventListener('click', () => wizState && copyText(wizState.r.txt, 'Record value'));
  $('wiz-copy-full').addEventListener('click', () => wizState && copyText(wizState.r.dnsName, 'Full DNS name'));
  $('wiz-copy-zone').addEventListener('click', () => wizState && copyText(wizState.r.zoneLine, 'Zone line'));
  $('wiz-2-back').addEventListener('click', () => wizGo(1));
  $('wiz-2-next').addEventListener('click', () => wizGo(3));

  // Step 3 navigation
  $('wiz-3-recheck').addEventListener('click', () => void wizRunDnsCheck());
  $('wiz-3-back').addEventListener('click', () => wizGo(2));
  $('wiz-3-next').addEventListener('click', () => wizGo(4));

  // Step 4 export, host guide, verify & reset
  $('wiz-export-pick').addEventListener('click', async () => {
    try {
      const p = await api('/api/pick', { purpose: 'folder' });
      if (!p.cancelled && p.path) {
        $('wiz-export-folder').value = p.path;
        await wizExportToFolder(p.path);
      }
    } catch (err) { toast(err.message); }
  });
  $('wiz-export-go').addEventListener('click', () => {
    const folder = $('wiz-export-folder').value.trim();
    if (!folder) { toast('Enter or choose your website root folder'); $('wiz-export-folder').focus(); return; }
    void wizExportToFolder(folder);
  });
  $('wiz-4-host').addEventListener('change', wizRefreshHostGuide);
  $('wiz-4-copy-host').addEventListener('click', () => wizHostSnippet && copyText(wizHostSnippet, 'Host config'));
  $('wiz-4-witness').addEventListener('click', () => openWitnessMode(wizState.r));
  $('wiz-verify-btn').addEventListener('click', () => void wizRunFinalVerify());
  $('wiz-witnesses').addEventListener('change', () => $('wiz-verify-result').replaceChildren());
  $('wiz-4-back').addEventListener('click', () => wizGo(3));
  $('wiz-4-restart').addEventListener('click', () => {
    wizState = null;
    wizStep = 1;
    result.replaceChildren();
    $('wiz-dns-result').replaceChildren();
    $('wiz-export-result').replaceChildren();
    $('wiz-verify-result').replaceChildren();
    wizUpdateStepper();
    $('kg-domain').focus();
  });

  for (const s of [1, 2, 3, 4]) {
    $(`wiz-nav-${s}`).addEventListener('click', () => { if (s === 1 || wizState) wizGo(s); });
  }

  const check = $('check-form');
  check.dataset.name = 'check';
  $('ck-witnesses').addEventListener('change', () => $('check-result').replaceChildren());
  check.addEventListener('submit', e => { e.preventDefault(); runCheck(); });
  wirePublish();
  wireWitness();
  wizUpdateStepper();
}

function publicRecord(rec) {
  if (!rec.witnesses?.length) return null;
  const date = t => new Date(t * 1000).toISOString().slice(0, 10);
  const summary = rec.conflict != null ? `Latest capture differs from DNS (${date(rec.conflict)})`
    : rec.on_record_since != null ? `On record since ${date(rec.on_record_since)}`
    : rec.first_seen != null ? `Key first seen ${date(rec.first_seen)}; reader threshold not met` : 'No usable capture';
  const link = (href, text) => h('a', { href, text, target: '_blank', rel: 'noopener noreferrer' });
  const names = { ia: 'Internet Archive', arquivo: 'Arquivo.pt', perma: 'Perma.cc' };
  const minimum = rec.min_witnesses === 1 ? 'one witness' : `${rec.min_witnesses} witnesses`;
  return fact('Public record', summary, h('small', { text: `The reader label requires ${minimum} at least ${rec.threshold / 86400} days ago. Not proof of signing time.` }),
    rec.witnesses.map(w => h('small', {}, `${names[w.id] || w.id}: ${w.note || ''}`,
      w.observations.map(o => link(o.url, ` ${date(o.at)} ${o.match ? 'matches' : 'differs'} `)),
      (w.links || []).map(url => link(url, ` ${url}`)))));
}

function wireWitness() {
  const form = $('witness-form'), fields = $('witness-fields'), out = $('witness-result');
  const confirm = $('witness-confirm');
  form.addEventListener('input', e => {
    if (e.target !== confirm) confirm.checked = false;
    if (['witness-domain', 'witness-selector'].includes(e.target.id)) $('witness-pointer').value = '';
    out.replaceChildren();
  });
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const action = e.submitter?.value || 'status';
    const guid = $('witness-pointer').value.trim();
    const req = {
      action, domain: $('witness-domain').value.trim(), selector: $('witness-selector').value.trim(),
      ids: [...form.querySelectorAll('[name=service]:checked')].map(i => i.value),
      minimum: Number($('verify-minimum').value), pointer: action === 'save' && guid ? `perma:${guid}` : '',
      confirm: action === 'save' && confirm.checked,
    };
    confirm.checked = false;
    fields.disabled = true;
    out.replaceChildren(busyCard(action === 'save' ? 'Checking the live file and requested saves…' : 'Checking DNS and captures…'));
    try {
      const r = await api('/api/witness', req);
      out.replaceChildren(card(r.revoked || r.conflict != null ? 'invalid' : 'other',
        r.revoked ? 'DNS revokes this selector' : 'Key record', h('code', { text: r.url }),
        h('button', { type: 'button', onclick: () => copyText(r.url, 'Key URL') }, 'Copy URL'),
        h('pre', { text: r.dns }), facts(publicRecord(r)),
        (r.saves || []).map(s => h('p', {}, `${s.id}: ${s.status} `,
          s.link && h('a', { href: s.link, target: '_blank', rel: 'noopener noreferrer', text: s.link }),
          s.pointer && h('code', { text: ` wit=${s.pointer}` }), s.error && h('span', { class: 'warn', text: s.error })))));
    } catch (err) { out.replaceChildren(errorCard('Could not check the key record', err)); }
    finally { fields.disabled = false; }
  });
  $('add-witness-form').addEventListener('submit', async e => {
    e.preventDefault();
    const target = $('add-witness-result');
    target.replaceChildren(busyCard('Adding local witness pointers…'));
    try {
      const file = await upload($('witness-file').files[0]);
      const r = await api('/api/add-witness', { file: file.id });
      target.replaceChildren(saveLink(r.id, r.name, 'Save updated copy'));
    } catch (err) { target.replaceChildren(errorCard('Could not add pointers', err)); }
  });
}

function wirePublish() {
  const form = $('publish-form');
  form.dataset.name = 'publish';
  const fields = $('publish-fields');
  const archive = $('publish-archive');
  const confirm = $('publish-confirm');
  const btn = $('publish-btn');
  const out = $('publish-result');
  const access = $('publish-access');
  const secret = $('publish-secret');
  const history = subPicker('publish-history', 'history', changed);

  function refresh() {
    const sending = archive.value === 'auto';
    $('publish-credentials').hidden = archive.value !== 'auto';
    if (archive.value !== 'auto') access.value = secret.value = '';
    $('publish-consent').hidden = !sending;
    btn.textContent = sending ? 'Publish key history' : 'Check history and get archive links';
    btn.disabled = history.busy || (sending && !confirm.checked);
  }
  function changed(e) {
    if (e?.target !== confirm) confirm.checked = false;
    out.replaceChildren();
    refresh();
  }
  form.addEventListener('input', changed);
  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (fields.disabled || btn.disabled) return;
    const body = {
      domain: $('publish-domain').value, archive: archive.value, history: history.id,
      access: access.value, secret: secret.value, confirm: confirm.checked,
    };
    fields.disabled = true;
    confirm.checked = false;
    access.value = secret.value = '';
    out.replaceChildren(busyCard(body.confirm ? 'Checking history and publishing. This may take several minutes…' : 'Checking the live history and key files…'));
    try {
      const r = await api('/api/history-publish', body);
      out.replaceChildren(...renderPublication(r));
    } catch (err) {
      out.replaceChildren(errorCard('Could not confirm publication', err));
      markInvalid(form, err.field);
    } finally {
      fields.disabled = false;
      refresh();
    }
  });
  refresh();
}

const ARCHIVE_BADGES = {
  manual: ['plain', 'Ready to save'],
  archived: ['good', 'Verified'],
  not_served: ['plain', 'Not served (skipped)'],
  not_submitted: ['bad', 'Not submitted'],
  unconfirmed: ['warn', 'Unconfirmed'],
};

function archiveRow(a) {
  const [cls, label] = ARCHIVE_BADGES[a.status];
  const name = a.url.split('/').at(-1);
  const link = (href, text) => h('a', { class: 'button', target: '_blank', rel: 'noopener noreferrer',
    href, text, 'aria-label': `${text} for ${name}` });
  const manual = a.status === 'manual';
  return h('li', {}, h('div', { class: 'file-chip-info' },
    h('div', {}, h('span', { class: `badge ${cls}`, text: label }), h('code', { text: a.url })),
    a.error && h('p', { class: 'verdict-reason', text: a.error }),
    a.error && a.job_id && h('p', { class: 'hint', text: `Archive job: ${a.job_id}` }),
    h('div', { class: 'input-row' },
      manual && link(a.save_url, 'Save Page Now'),
      manual && h('button', { type: 'button', class: 'small', 'aria-label': `Copy URL for ${name}`,
        onclick: () => copyText(a.url, 'File URL') }, 'Copy URL'),
      manual && h('button', { type: 'button', class: 'small', 'aria-label': `Copy save link for ${name}`,
        onclick: () => copyText(a.save_url, 'Save link') }, 'Copy save link'),
      a.snapshot_url && link(a.snapshot_url, 'View verified snapshot'),
      link(a.snapshots_url, 'Past captures'))));
}

function renderPublication(r) {
  const cards = [card('verified', `History checked: ${r.entries} ${r.entries === 1 ? 'entry' : 'entries'}`,
    h('div', { class: 'input-row' }, h('code', { text: r.url }),
      h('button', { type: 'button', class: 'copy-btn', onclick: () => copyText(r.url, 'History URL') }, 'Copy URL')),
    r.warnings.map(text => h('p', { class: 'note', text })))];
  if (r.archive) {
    const files = [r.archive, ...(r.key_archives ?? [])];
    const manual = r.archive.status === 'manual';
    const failed = files.filter(f => f.error).length;
    const skipped = files.filter(f => f.status === 'not_served').length;
    const verified = files.filter(f => f.status === 'archived').length;
    let title = manual ? 'Finish saving at Archive.org' : `Archive.org: ${verified} verified`;
    if (skipped) title += `, ${skipped} skipped`;
    if (failed) title += `, ${failed} failed`;
    cards.push(card(failed ? 'invalid' : manual || skipped ? 'other' : 'verified', title,
      manual && h('p', { text: 'No capture requested yet. Open Save Page Now for each file you want to archive. If asked, paste that file’s URL.' }),
      h('ul', { class: 'saved-list' }, files.map(archiveRow))));
  }
  return cards;
}

function publishedFile(id, url, file, ...extra) {
  return h('div', { class: 'code-box', id },
    h('div', { class: 'code-head' }, h('strong', { text: url }),
      h('span', { class: 'saved-actions' }, ...extra,
        saveLink(file.id, file.downloadName || file.name, 'Download', { class: 'button copy-btn', 'aria-label': `Download ${file.downloadName || file.name}` }))));
}

function renderStep1Created(r) {
  return card('verified', 'Key created',
    h('p', { class: 'verdict-headline' }, `New ${r.algorithmName} key `, h('span', { class: 'verdict-domain', text: r.selector }), ' for ', h('span', { class: 'verdict-domain', text: r.domain })),
    h('p', { class: 'verdict-reason', text: 'Back up your private key (.pem) offline. Never upload it to your website. Use DNSSEC if possible. For unsigned DNS, add the key to your signed history before publishing the DNS record.' }),
    h('p', { class: 'hint', text: `Saved in ${r.folder}:` }),
    savedList(r.files),
    facts(fact('Algorithm', r.algorithmLabel)),
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: 'primary', id: 'wiz-1-next', onclick: () => wizGo(2) }, 'Next: Update DNS →'),
      h('button', { type: 'button', id: 'use-key-btn', onclick: () => useKeyForSigning(r) }, 'Use this key to sign')));
}

const LEVELS = { ok: ['good', 'OK'], warning: ['warn', 'Warning'], error: ['bad', 'Problem'], info: ['plain', 'Info'] };
function levelBadge(level) {
  const [cls, text] = LEVELS[level] || LEVELS.info;
  return h('span', { class: `badge ${cls}`, text });
}

function renderCheck(r) {
  const domain = h('span', { class: 'verdict-domain', text: r.domain });
  let title, headline;
  if (r.ready) { title = r.verdict; headline = ['Signatures from ', domain, ' will verify']; }
  else if (r.revoked) { title = 'Revoked'; headline = [`Key "${r.selector}" of `, domain, ' is revoked']; }
  else { title = 'Not ready'; headline = ['Setup is incomplete for ', domain]; }
  const fileFact = (label, f) => fact(label, levelBadge(f.level), h('code', { text: f.url }),
    h('small', { text: f.summary }), f.hint ? h('small', { text: f.hint }) : null);
  const record = r.dns.record || (r.dns.txt.length ? r.dns.txt.join('\n') : '');
  return card(r.kind, title,
    h('p', { class: 'verdict-headline' }, ...headline),
    h('p', { class: 'verdict-reason', text: r.summary }),
    facts(
      fact('DNS record', levelBadge(r.dns.level), h('code', { text: r.dns.name }), h('small', { text: r.dns.summary })),
      fileFact('HTTPS line', r.https),
      fileFact('Public key (optional)', r.pub),
      publicRecord(r),
    ),
    historyFacts(r.historyRows),
    r.historyNote ? h('p', { class: 'note', text: r.historyNote }) : null,
    h('details', { class: 'details' }, h('summary', { text: 'Details' }),
      h('dl', {}, [['Selector', r.selector], ['Resolver', r.resolver], ['Algorithm', r.dns.algorithm || '—'], ['DNSSEC', r.dns.state || '—']]
        .map(([k, v]) => h('div', {}, h('dt', { text: k }), h('dd', { text: v })))),
      record ? h('pre', { text: record }) : null),
    r.revocation_record ? h('details', { class: 'details' }, h('summary', { text: 'How to revoke this key' }),
      h('p', { class: 'hint', text: 'If the key is lost or stolen, publish this record in DNS immediately. Update any website copy and request fresh captures. Never wait for an archive to revoke.' }),
      h('pre', { text: r.revocation_record })) : null);
}

// ---------- lifecycle ----------

function stopped(title, text) {
  clearInterval(pingTimer);
  document.body.replaceChildren(h('div', { class: 'stopped' },
    h('img', { src: `/assets/mark.svg?t=${encodeURIComponent(TOKEN)}`, alt: '' }),
    h('h1', { text: title }), h('p', { text: text })));
  document.title = 'SDPP Desktop stopped';
}

let pingTimer;
let pingFailures = 0;
async function ping() {
  try {
    const res = await fetch('/api/ping', { method: 'POST', headers: { 'X-SDPP-Token': TOKEN } });
    pingFailures = res.ok ? 0 : pingFailures + 1;
  } catch {
    pingFailures++;
  }
  if (pingFailures >= 3) stopped('SDPP Desktop is not running', 'Start sdpp again to keep using the app. You can close this tab.');
}

async function init() {
  try {
    const res = await fetch('/api/info', { headers: { 'X-SDPP-Token': TOKEN } });
    if (res.ok) INFO = { ...INFO, ...(await res.json()) };
  } catch { /* keep defaults */ }
  if (INFO.saveDir) $('sign-drop').querySelector('.dropzone-sub').append(' Files you drop here are saved in ', h('code', { text: INFO.saveDir }), '.');
  wireTabs();
  wireVerify();
  wireSign();
  wireKeys();
  $('quit-btn').addEventListener('click', async () => {
    try { await api('/api/quit'); } catch { /* already stopped */ }
    stopped('SDPP Desktop has stopped', 'You can close this tab. Start sdpp again whenever you need it.');
  });
  ping();
  pingTimer = setInterval(ping, 5000);
  window.addEventListener('pagehide', () => navigator.sendBeacon(`/api/bye?t=${encodeURIComponent(TOKEN)}`));
}

init();
