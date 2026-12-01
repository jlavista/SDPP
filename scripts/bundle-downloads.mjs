import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, rmSync } from 'node:fs';

const out = 'public/downloads';
mkdirSync(out, { recursive: true });
execFileSync('tar', ['-cf', `${out}/sdpp-cli.tar`, '-C', 'python',
  'pyproject.toml', 'LICENSE', 'sdpp/__init__.py', 'sdpp/cli.py', 'sdpp/core.py', 'sdpp/doh.py', 'sdpp/embed.py', 'sdpp/timestamps.py'], { stdio: 'inherit' });
copyFileSync('web/core.ts', `${out}/core.ts.txt`);
copyFileSync('web/timestamps.ts', `${out}/timestamps.ts.txt`);
for (const name of ['sdpp-test-vectors-00.json', 'sdpp-dns-assurance-cases-00.json', 'sdpp-timestamp-example-00.json', 'sdpp-embedded-vectors-00.json']) {
  copyFileSync(`fixtures/${name}`, `${out}/${name}`);
}

// Stable, byte-exact URLs for the official sample: /examples/dispatch.txt and its detached signature.
const examples = 'public/examples';
rmSync(examples, { recursive: true, force: true });
mkdirSync(examples);
for (const name of ['dispatch.txt', 'dispatch.txt.sdpp']) {
  if (existsSync(`examples/${name}`)) copyFileSync(`examples/${name}`, `${examples}/${name}`);
}
