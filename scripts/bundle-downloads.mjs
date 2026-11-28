import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync } from 'node:fs';

const out = 'public/downloads';
mkdirSync(out, { recursive: true });
execFileSync('tar', ['-cf', `${out}/sdpp-cli.tar`, '-C', 'python',
  'pyproject.toml', 'sdpp/__init__.py', 'sdpp/cli.py', 'sdpp/core.py', 'sdpp/doh.py', 'sdpp/timestamps.py'], { stdio: 'inherit' });
copyFileSync('web/core.ts', `${out}/core.ts.txt`);
copyFileSync('web/timestamps.ts', `${out}/timestamps.ts.txt`);
for (const name of ['sdpp-test-vectors-00.json', 'sdpp-dns-assurance-cases-00.json', 'sdpp-timestamp-example-00.json']) {
  copyFileSync(`fixtures/${name}`, `${out}/${name}`);
}
