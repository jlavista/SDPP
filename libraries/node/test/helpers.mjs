// Shared fixtures and helpers for the conformance tests (libraries/API.md).
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as sdpp from '../dist/index.js';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const fixture = name => JSON.parse(readFileSync(join(ROOT, 'fixtures', name), 'utf8'));

export const V = fixture('sdpp-test-vectors-00.json');
export const P = V.positive;
export const BOUNDARIES = fixture('ed25519-boundaries.json').tests;
export const DNS_CASES = fixture('sdpp-dns-assurance-cases-00.json').cases;
export const STAMP = fixture('sdpp-timestamp-example-00.json');
export const EMBEDDED = fixture('sdpp-embedded-vectors-00.json').cases;

export const hex = value => new Uint8Array(Buffer.from(value, 'hex'));
export const b64 = value => new Uint8Array(Buffer.from(value, 'base64'));
export const text = value => new Uint8Array(Buffer.from(value, 'latin1'));
export const str = bytes => Buffer.from(bytes).toString('latin1');

export const CONTENT = hex(P.content_hex);
export const SIDECAR = text(P.record + '\n');
export const KEY = sdpp.loadPrivateKey(hex(P.seed_hex));
export const T = 1795284000;
export const SECURE = { txt: [P.dns_txt], state: 'secure' };
export const NAMES = { html: 'page.html', js: 'app.js', css: 'site.css', json: 'data.json' };
// Offsets of one content byte per format (as in python/tests/test_embedded.py).
export const FLIP = {
  png: () => 40, jpeg: (u, s) => s.length - 40, webp: () => 24, gif: () => 24, pdf: () => 200,
  mov: u => u.length - 40, mp4: u => u.length - 40, webm: () => 80, mp3: () => 600,
  docx: () => 100, xlsx: () => 100, pptx: () => 100, html: () => 60, js: () => 20, css: () => 15, json: () => 12,
};

export const noNetwork = () => { throw new Error('Unexpected network access'); };
export const secure = () => SECURE;

/** Python interpreter with the reference package importable (SDPP_PYTHON, else `python`), or undefined. */
export const PYTHON = (() => {
  const candidate = process.env.SDPP_PYTHON || 'python';
  try {
    execFileSync(candidate, ['-c', 'import sdpp, pyhanko'], { env: pythonEnv(), stdio: 'ignore' });
    return candidate;
  } catch {
    return undefined;
  }
})();

function pythonEnv() {
  const extra = [join(ROOT, 'python'), join(ROOT, 'python', 'tests')];
  const current = process.env.PYTHONPATH ? [process.env.PYTHONPATH] : [];
  return { ...process.env, PYTHONPATH: [...extra, ...current].join(process.platform === 'win32' ? ';' : ':'), PYTHONIOENCODING: 'utf-8' };
}

/** Run Python code (or `-m`/script arguments) against the reference implementation and return stdout. */
export function python(args, { env = {}, ...options } = {}) {
  return execFileSync(PYTHON, args, { encoding: 'utf8', maxBuffer: 64 << 20, ...options, env: { ...pythonEnv(), ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
}
