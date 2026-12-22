import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { buildIntegrations } from './build-integrations.mjs';
import { listName } from './check-tsa-roots.mjs';

const LIBRARY_VERSION = '0.3.0';
const APP_PREVIEW_VERSION = '0.7.0-preview.1';
const out = 'public/downloads';
// Release archives (libraries, desktop app and CLI) are built into libraries/packages.
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
execFileSync('tar', ['-cf', `${out}/sdpp-python.tar`, '--exclude=__pycache__', '--exclude=*.pyc', '-C', 'python',
  'pyproject.toml', 'LICENSE', 'sdpp'], { stdio: 'inherit' });
copyFileSync('web/core.ts', `${out}/core.ts.txt`);
copyFileSync('web/witness.ts', `${out}/witness.ts.txt`);
copyFileSync('examples/github-action/sign-documents.yml', `${out}/sign-documents.yml`);
copyFileSync('web/timestamps.ts', `${out}/timestamps.ts.txt`);
copyFileSync('web/dnssec-archive.ts', `${out}/dnssec-archive.ts.txt`);
copyFileSync('web/dnssec-crypto.ts', `${out}/dnssec-crypto.ts.txt`);

// The built-in public TSA roots as a PEM file, for `sdpp verify --tsa-ca public-tsa-roots.pem`.
copyFileSync(`trust/${listName}`, `${out}/public-tsa-roots.pem`);
for (const name of readdirSync('trust')) {
  if (/^(public-tsa-roots-\d{4}-\d{2}-\d{2}\.pem|tsa-policy-\d{4}-\d{2}-\d{2}\.txt|witness-policy-\d{4}-\d{2}-\d{2}\.json)$/.test(name)) {
    copyFileSync(`trust/${name}`, `${out}/${name}`);
  }
}

// The witness sources are not the sources of the published LIBRARY_VERSION packages.
for (const lang of ['go', 'rust', 'csharp', 'java']) {
  if (!existsSync(`libraries/${lang}`)) continue;
  execFileSync('tar', ['-cf', `${out}/sdpp-${lang}-witness-preview-src.tar`, '--exclude=node_modules', '--exclude=target', '--exclude=bin', '--exclude=obj', '--exclude=dist',
    '-C', 'libraries', lang], { stdio: 'inherit' });
}
if (existsSync('libraries/node')) {
  // Shared web modules resolve their dependencies from the root, not libraries/node.
  execFileSync('tar', ['-cf', `${out}/sdpp-node-witness-preview-src.tar`, '--exclude=node_modules', '--exclude=dist', '--exclude=build',
    'package.json', 'package-lock.json', 'LICENSE', 'libraries/node', 'web'], { stdio: 'inherit' });
}
if (existsSync('apps/sdpp-desktop') && existsSync('libraries/go')) {
  // Keep the local go.mod replacement intact. Include build inputs, not a publisher's working directory.
  const app = 'apps/sdpp-desktop';
  const sources = [app, 'libraries/go'].flatMap(dir => readdirSync(dir)
    .filter(name => /^(?:go\.mod|go\.sum|LICENSE|rsrc_windows_\w+\.syso|.+\.go)$/.test(name) && !name.endsWith('_test.go'))
    .map(name => `${dir}/${name}`));
  execFileSync('tar', ['-cf', `${out}/sdpp-desktop-witness-preview-src.tar`, ...sources,
    `${app}/ui`, `${app}/sigsum_policies`, `${app}/public_suffix_list.dat`], { stdio: 'inherit' });
}
copyFileSync('libraries/API.md', `${out}/sdpp-library-api.md`);
if (existsSync('libraries/packages')) {
  const appVersion = JSON.parse(readFileSync('package.json', 'utf8')).version;
  // Already-installed Actions pin this exact URL and hash. Never substitute a newer binary.
  const pinned = new Map([
    ['sdpp-cli-0.5.0-linux-amd64.tar.gz', 'cae44c751575d71f2d86b8193a4657b9fb57e10c242d45bda7cff4381a59162d'],
    ['sdpp-cli-0.5.1-linux-amd64.tar.gz', 'b165207b593630c2e42347097f9455e031ca123904e107c261bfb5d4d27138c4'],
    ['sdpp-cli-0.5.2-linux-amd64.tar.gz', 'bd2d5bb5b17523a954ac5d1c35f940571b8ec0e2d83035248a97f64b0a3c5c6d'],
  ]);
  for (const name of readdirSync('libraries/packages')) {
    const versions = /^sdpp-(cli|desktop)-/.test(name) ? [appVersion, APP_PREVIEW_VERSION] : [LIBRARY_VERSION];
    if (pinned.has(name)) {
      const hash = createHash('sha256').update(readFileSync(`libraries/packages/${name}`)).digest('hex');
      if (hash !== pinned.get(name)) throw new Error(`Changed pinned archive: ${name}`);
    }
    if (pinned.has(name) || versions.some(v => name.includes(`-${v}.`) || name.includes(`-${v}-`)) || name === `Sdpp.${LIBRARY_VERSION}.nupkg`) {
      copyFileSync(`libraries/packages/${name}`, `${out}/${name}`);
    }
  }
}
for (const name of ['sdpp-test-vectors-00.json', 'sdpp-negative-vectors-00.json', 'sdpp-dns-assurance-cases-00.json',
  'sdpp-timestamp-example-00.json', 'sdpp-timestamp-trust-00.json', 'sdpp-embedded-vectors-00.json', 'sdpp-keyhistory-vectors-00.json',
  'sdpp-live-dnssec-00.json', 'sdpp-witness-cases-00.json',
  'sdpp-sigsum-vectors-00.json']) {
  copyFileSync(`fixtures/${name}`, `${out}/${name}`);
}

// The PDF draft has its own download, derived from the shared suite so cases cannot drift.
const embedded = JSON.parse(readFileSync('fixtures/sdpp-embedded-vectors-00.json', 'utf8'));
const pdfCases = embedded.cases.filter(c => c.binding === 'pdf');
if (!pdfCases.length) throw new Error('Missing PDF conformance cases');
writeFileSync(`${out}/sdpp-pdf-vectors-00.json`, JSON.stringify({
  ...embedded, description: 'PDF cases from sdpp-embedded-vectors-00.json.', cases: pdfCases,
}, null, 2) + '\n');

// Stable, byte-exact URLs for the live samples and their detached signatures: /examples/dispatch.txt (pq1, the
// official sample), /examples/mldsa65.txt (pq65) and /examples/revoked.txt (revoked-pq).
const examples = 'public/examples';
rmSync(examples, { recursive: true, force: true });
mkdirSync(examples);
for (const name of ['dispatch.txt', 'dispatch.txt.sdpp', 'mldsa65.txt', 'mldsa65.txt.sdpp', 'revoked.txt', 'revoked.txt.sdpp']) {
  if (existsSync(`examples/${name}`)) copyFileSync(`examples/${name}`, `${examples}/${name}`);
}
if (existsSync('examples/documents')) {
  mkdirSync(`${examples}/documents`, { recursive: true });
  for (const name of readdirSync('examples/documents')) {
    if (name === '.gitkeep') continue;
    copyFileSync(`examples/documents/${name}`, `${examples}/documents/${name}`);
  }
}
// The example.org key history loaded by key-history.html (test keys only, never a real domain's history).
mkdirSync(`${examples}/key-history`, { recursive: true });
copyFileSync('examples/key-history/entries.txt', `${examples}/key-history/entries.txt`);

// Release files signed by scripts/sign-release.ps1 with the live key, copied unchanged.
if (existsSync('releases')) {
  for (const name of readdirSync('releases')) {
    copyFileSync(`releases/${name}`, name.startsWith('sample-') ? `${examples}/${name}` : `${out}/${name}`);
  }
}

// Platform integrations (WordPress plugin, Cloudflare Worker, Drupal module, OJS plugin).
await buildIntegrations(out);

const sums = readdirSync(out).sort().map(name => {
  const digest = createHash('sha256').update(readFileSync(`${out}/${name}`)).digest('hex');
  return `${digest}  ${name}`;
});
writeFileSync(`${out}/SHA256SUMS.txt`, sums.join('\n') + '\n');
