import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { buildIntegrations } from './build-integrations.mjs';

const LIBRARY_VERSION = '0.2.2';
const out = 'public/downloads';
// Release archives (libraries, desktop app and CLI) are built into libraries/packages.
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
execFileSync('tar', ['-cf', `${out}/sdpp-python.tar`, '--exclude=__pycache__', '--exclude=*.pyc', '-C', 'python',
  'pyproject.toml', 'LICENSE', 'sdpp'], { stdio: 'inherit' });
copyFileSync('web/core.ts', `${out}/core.ts.txt`);
copyFileSync('examples/github-action/sign-documents.yml', `${out}/sign-documents.yml`);
copyFileSync('web/timestamps.ts', `${out}/timestamps.ts.txt`);
copyFileSync('web/dnssec-archive.ts', `${out}/dnssec-archive.ts.txt`);
copyFileSync('web/dnssec-crypto.ts', `${out}/dnssec-crypto.ts.txt`);

// The built-in public TSA roots as a PEM file, for `sdpp verify --tsa-ca public-tsa-roots.pem`.
const roots = /PUBLIC_TSA_ROOTS_PEM = `([\s\S]*?)`/.exec(readFileSync('web/public-tsa-roots.ts', 'utf8'));
if (!roots) throw new Error('PUBLIC_TSA_ROOTS_PEM not found');
writeFileSync(`${out}/public-tsa-roots.pem`, roots[1].trim() + '\n');

// Source archives for each language library (packages built by the library toolchains, if present).
for (const lang of ['go', 'rust', 'csharp', 'java']) {
  if (!existsSync(`libraries/${lang}`)) continue;
  execFileSync('tar', ['-cf', `${out}/sdpp-${lang}-${LIBRARY_VERSION}-src.tar`, '--exclude=node_modules', '--exclude=target', '--exclude=bin', '--exclude=obj', '--exclude=dist',
    '-C', 'libraries', lang], { stdio: 'inherit' });
}
if (existsSync('libraries/node')) {
  // Node.js sources reuse the shared protocol modules in web/*.ts (resolved via tsconfig rootDir ../..).
  execFileSync('tar', ['-cf', `${out}/sdpp-node-${LIBRARY_VERSION}-src.tar`, '--exclude=node_modules', '--exclude=dist', '--exclude=build',
    'libraries/node', 'web'], { stdio: 'inherit' });
}
copyFileSync('libraries/API.md', `${out}/sdpp-library-api.md`);
if (existsSync('libraries/packages')) {
  const appVersion = JSON.parse(readFileSync('package.json', 'utf8')).version;
  // Already-installed Actions pin this exact URL and hash. Never substitute a newer binary.
  const pinned = new Map([
    ['sdpp-cli-0.5.0-linux-amd64.tar.gz', 'cae44c751575d71f2d86b8193a4657b9fb57e10c242d45bda7cff4381a59162d'],
    ['sdpp-cli-0.5.1-linux-amd64.tar.gz', 'b165207b593630c2e42347097f9455e031ca123904e107c261bfb5d4d27138c4'],
  ]);
  for (const name of readdirSync('libraries/packages')) {
    const version = /^sdpp-(cli|desktop)-/.test(name) ? appVersion : LIBRARY_VERSION;
    if (pinned.has(name)) {
      const hash = createHash('sha256').update(readFileSync(`libraries/packages/${name}`)).digest('hex');
      if (hash !== pinned.get(name)) throw new Error(`Changed pinned archive: ${name}`);
    }
    if (pinned.has(name) || name.includes(`-${version}.`) || name.includes(`-${version}-`) || name === `Sdpp.${version}.nupkg`) {
      copyFileSync(`libraries/packages/${name}`, `${out}/${name}`);
    }
  }
}
for (const name of ['sdpp-test-vectors-00.json', 'sdpp-negative-vectors-00.json', 'sdpp-dns-assurance-cases-00.json',
  'sdpp-timestamp-example-00.json', 'sdpp-embedded-vectors-00.json', 'sdpp-keyhistory-vectors-00.json',
  'sdpp-sigsum-vectors-00.json']) {
  copyFileSync(`fixtures/${name}`, `${out}/${name}`);
}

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
