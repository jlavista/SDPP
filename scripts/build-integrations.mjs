import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { build } from 'vite';

export const INTEGRATIONS_VERSION = '0.4.0-preview.10';

// Standard IEEE 802.3 CRC-32 table for POSIX-safe deterministic ZIP archives.
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC32_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function walkFiles(rootDir, baseDir = rootDir) {
  const results = [];
  for (const name of readdirSync(rootDir).sort()) {
    const full = join(rootDir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...walkFiles(full, baseDir));
    } else {
      const rel = relative(baseDir, full).replace(/\\/g, '/');
      results.push({ full, rel, data: readFileSync(full) });
    }
  }
  return results;
}

function writePosixZip(sourceParentDir, rootFolderName, outZipPath) {
  const entries = walkFiles(join(sourceParentDir, rootFolderName), sourceParentDir);
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  // Deterministic DOS timestamp: 2026-01-01 00:00:00
  const dosTime = 0;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.rel, 'utf8');
    const raw = entry.data;
    const compressed = deflateRawSync(raw, { level: 9 });
    const useDeflate = compressed.length < raw.length;
    const payload = useDeflate ? compressed : raw;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(raw);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(payload.length, 18);
    localHeader.writeUInt32LE(raw.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);
    localParts.push(localHeader, nameBuf, payload);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE((3 << 8) | 20, 4); // Unix creator
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(payload.length, 20);
    centralHeader.writeUInt32LE(raw.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE((0o100644 << 16) >>> 0, 38); // rw-r--r--
    centralHeader.writeUInt32LE(offset, 42);
    centralParts.push(centralHeader, nameBuf);

    offset += localHeader.length + nameBuf.length + payload.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  writeFileSync(outZipPath, Buffer.concat([...localParts, centralDir, eocd]));
}

export async function buildIntegrations(outDir = 'public/downloads') {
  const root = resolve('.');
  const absOut = resolve(outDir);
  mkdirSync(absOut, { recursive: true });

  const stage = mkdtempSync(join(tmpdir(), 'sdpp-integrations-'));
  try {
    // 1. Compile the self-contained browser ML-DSA helper shared by WordPress, Drupal & OJS.
    const bundleDir = join(stage, 'bundle');
    await build({
      configFile: false,
      logLevel: 'warn',
      root,
      build: {
        outDir: bundleDir,
        emptyOutDir: true,
        target: 'es2022',
        minify: true,
        lib: {
          entry: resolve(root, 'integrations/shared/sdpp-browser.ts'),
          formats: ['es'],
          fileName: () => 'sdpp-browser.js',
        },
        rolldownOptions: {
          output: {
            codeSplitting: false,
          },
        },
      },
    });
    const browserBundlePath = join(bundleDir, 'sdpp-browser.js');
    const licensePath = resolve(root, 'LICENSE');

    // 2. Stage & package WordPress plugin (ZIP with sdpp-provenance/ root folder).
    const wpParent = join(stage, 'wp');
    const wpRoot = join(wpParent, 'sdpp-provenance');
    cpSync(resolve(root, 'integrations/wordpress'), wpRoot, { recursive: true });
    copyFileSync(browserBundlePath, join(wpRoot, 'assets', 'sdpp-browser.js'));
    copyFileSync(licensePath, join(wpRoot, 'LICENSE'));
    const wpZip = `sdpp-wordpress-${INTEGRATIONS_VERSION}.zip`;
    writePosixZip(wpParent, 'sdpp-provenance', join(absOut, wpZip));

    // 3. Stage & package Cloudflare Worker + 1-command setup (ZIP with sdpp-cloudflare/ root folder).
    const cfParent = join(stage, 'cf');
    const cfRoot = join(cfParent, 'sdpp-cloudflare');
    cpSync(resolve(root, 'integrations/cloudflare'), cfRoot, {
      recursive: true,
      filter: (src) => !src.replace(/\\/g, '/').endsWith('/test'),
    });
    copyFileSync(licensePath, join(cfRoot, 'LICENSE'));
    const cfZip = `sdpp-cloudflare-${INTEGRATIONS_VERSION}.zip`;
    writePosixZip(cfParent, 'sdpp-cloudflare', join(absOut, cfZip));

    // Also publish the single-file Worker directly for quick copy-paste / curl.
    const cfWorkerFile = `sdpp-cloudflare-worker-${INTEGRATIONS_VERSION}.js`;
    copyFileSync(resolve(root, 'integrations/cloudflare/src/worker.js'), join(absOut, cfWorkerFile));

    // 4. Stage & package Drupal 10/11 module (tar.gz with sdpp/ root folder).
    const drupalParent = join(stage, 'drupal');
    const drupalRoot = join(drupalParent, 'sdpp');
    cpSync(resolve(root, 'integrations/drupal'), drupalRoot, { recursive: true });
    copyFileSync(browserBundlePath, join(drupalRoot, 'js', 'sdpp-browser.js'));
    copyFileSync(licensePath, join(drupalRoot, 'LICENSE'));
    const drupalTgz = `sdpp-drupal-${INTEGRATIONS_VERSION}.tar.gz`;
    execFileSync('tar', ['-czf', join(absOut, drupalTgz), '-C', drupalParent, 'sdpp'], { stdio: 'inherit' });

    // 5. Stage & package OJS 3.3/3.4 plugin (tar.gz with sdpp/ root folder).
    const ojsParent = join(stage, 'ojs');
    const ojsRoot = join(ojsParent, 'sdpp');
    cpSync(resolve(root, 'integrations/ojs'), ojsRoot, { recursive: true });
    copyFileSync(browserBundlePath, join(ojsRoot, 'js', 'sdpp-browser.js'));
    copyFileSync(licensePath, join(ojsRoot, 'LICENSE'));
    const ojsTgz = `sdpp-ojs-${INTEGRATIONS_VERSION}.tar.gz`;
    execFileSync('tar', ['-czf', join(absOut, ojsTgz), '-C', ojsParent, 'sdpp'], { stdio: 'inherit' });

    // 6. Write SHA-256 checksums for all published integration artifacts.
    const artifacts = [wpZip, cfZip, drupalTgz, ojsTgz, cfWorkerFile];
    const lines = artifacts.map((name) => {
      const hash = createHash('sha256').update(readFileSync(join(absOut, name))).digest('hex');
      return `${hash}  ${name}`;
    });
    const sumsFile = `sdpp-integrations-${INTEGRATIONS_VERSION}-SHA256SUMS.txt`;
    writeFileSync(join(absOut, sumsFile), lines.join('\n') + '\n', 'utf8');

    return artifacts.map((name) => ({
      name,
      bytes: statSync(join(absOut, name)).size,
    }));
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))) {
  const results = await buildIntegrations();
  for (const r of results) {
    console.log(`Built ${r.name} (${(r.bytes / 1024).toFixed(1)} KB)`);
  }
}
