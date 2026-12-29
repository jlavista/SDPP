// Shared fixtures and helpers for the conformance tests (libraries/API.md, "Conformance").
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

function fixture(name) {
  const path = join(ROOT, 'fixtures', name);
  return JSON.parse(readFileSync(path, 'utf8'));
}

export const V = fixture('sdpp-test-vectors-02.json');
export const WITNESS = fixture('sdpp-witness-cases-03.json');
/** The reference vector the other fixtures build on (mldsa87, detached, example.org / key1). */
export const REF = V?.vectors?.find(v => v.id === 'mldsa87-detached');
export const KEY_FILES = fixture('sdpp-keyfile-vectors-00.json');
export const NEGATIVE = fixture('sdpp-negative-vectors-00.json');
export const DNS = fixture('sdpp-dns-assurance-cases-02.json');
export const STAMP = fixture('sdpp-timestamp-example-00.json');
export const EMBEDDED = fixture('sdpp-embedded-vectors-00.json');

function pending(name, ready) {
  if (!REF || !ready) throw new Error(`Missing ML-DSA conformance data in fixtures/${name}`);
  return false;
}
export const PENDING = {
  vectors: pending('sdpp-test-vectors-02.json', true),
  negative: pending('sdpp-negative-vectors-00.json', Array.isArray(NEGATIVE?.cases)),
  dns: pending('sdpp-dns-assurance-cases-02.json', DNS?.cases?.some(c => 'dns_state' in c)),
  timestamp: pending('sdpp-timestamp-example-00.json', typeof STAMP?.record_with_tokens === 'string'),
  embedded: pending('sdpp-embedded-vectors-00.json', EMBEDDED?.cases?.some(c => c.id === 'jpeg-multisegment')),
};

export const hex = value => new Uint8Array(Buffer.from(value, 'hex'));
export const b64 = value => new Uint8Array(Buffer.from(value, 'base64'));
export const text = value => new Uint8Array(Buffer.from(value, 'latin1'));
export const str = bytes => Buffer.from(bytes).toString('latin1');
export const toB64 = bytes => Buffer.from(bytes).toString('base64');
export const same = (a, b, message) => {
  if (Buffer.compare(Buffer.from(a), Buffer.from(b)) !== 0) {
    throw new Error(`${message ? `${message}: ` : ''}bytes differ (${a.length} vs ${b.length} octets)`);
  }
};
/** The record line up to and including `b=`. */
export const unsignedPart = line => line.slice(0, line.indexOf('; b=') + 4);

export const T = 1795284000;
/** Fixed test keys (never published): seeds of 32 equal octets. */
export const KEY87 = Object.freeze({ algorithm: 'mldsa87', seed: new Uint8Array(32).fill(7) });
export const KEY65 = Object.freeze({ algorithm: 'mldsa65', seed: new Uint8Array(32).fill(9) });
// Older fixture files have no `filename`; text formats need one to be recognized.
const NAMES_BY_BINDING = { html: 'page.html', js: 'app.js', css: 'site.css', json: 'data.json' };
/** One unsigned sample file per binding, from the embedded fixtures (their unsigned bytes do not depend on keys). */
export const SAMPLES = new Map();
for (const c of EMBEDDED?.cases ?? []) {
  if (!c.unsigned_base64 || c.expect || SAMPLES.has(c.binding)) continue;
  SAMPLES.set(c.binding, { filename: c.filename ?? NAMES_BY_BINDING[c.binding] ?? `sample.${c.binding}`, data: b64(c.unsigned_base64) });
}

if (SAMPLES.size !== 16) throw new Error('Expected samples for all 16 active embedded bindings');

export const noNetwork = () => { throw new Error('Unexpected network access'); };
/** A lookupTxt hook answering one table of owner name → TXT strings with one DNSSEC state. */
export const answers = (table, state = 'secure') => name => ({ txt: table[name] ?? [], state });

const PYTHON_INIT = join(ROOT, 'python', 'sdpp', '__init__.py');

function pythonEnv() {
  const extra = [join(ROOT, 'python'), join(ROOT, 'python', 'tests')];
  const current = process.env.PYTHONPATH ? [process.env.PYTHONPATH] : [];
  return { ...process.env, PYTHONPATH: [...extra, ...current].join(process.platform === 'win32' ? ';' : ':'), PYTHONIOENCODING: 'utf-8' };
}

/**
 * Why the Python interop tests are skipped, or false (the Python port must declare version 0.4.0-preview.10). With
 * SDPP_REQUIRE_FIXTURES=1 they may not be skipped.
 */
export const PYTHON_SKIP = required((() => {
  const init = existsSync(PYTHON_INIT) ? readFileSync(PYTHON_INIT, 'utf8') : '';
  if (!/^__version__\s*=\s*["']0\.4\.0-preview\.10["']/m.test(init)) return 'python/sdpp does not declare __version__ = "0.4.0-preview.10" yet';
  try {
    execFileSync(process.env.SDPP_PYTHON || 'python', ['-c', 'import sdpp, pyhanko; assert sdpp.__version__ == "0.4.0-preview.10"'],
      { env: pythonEnv(), stdio: 'ignore' });
    return false;
  } catch {
    return 'no Python with python/sdpp 0.4.0-preview.10 and pyhanko (set SDPP_PYTHON)';
  }
})());

function required(reason) {
  if (reason && process.env.SDPP_REQUIRE_FIXTURES === '1') throw new Error(`Python interoperability is required: ${reason}`);
  return reason;
}

/** Run Python code (or a script with arguments) against the reference implementation and return stdout. */
export function python(args, { env = {}, ...options } = {}) {
  return execFileSync(process.env.SDPP_PYTHON || 'python', args, {
    encoding: 'utf8', maxBuffer: 256 << 20, ...options, env: { ...pythonEnv(), ...env }, stdio: ['pipe', 'pipe', 'pipe'],
  });
}
