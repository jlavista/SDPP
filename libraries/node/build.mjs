// Bundles src/index.ts (which reuses ../../web/*.ts) into a self-contained dist/index.js and dist/index.d.ts.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { rolldown } from 'rolldown';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
rmSync(join(here, 'dist'), { recursive: true, force: true });
rmSync(join(here, 'build'), { recursive: true, force: true });
mkdirSync(join(here, 'dist'));

const webNetwork = join(here, '..', '..', 'web', 'network.ts');
const bundle = await rolldown({
  input: join(here, 'src', 'index.ts'),
  platform: 'node',
  external: [/^node:/],
  logLevel: 'warn',
  plugins: [{
    // web/doh.ts fetches through web/network.ts (browser fetch); in Node it uses src/node-network.ts (HTTP/2).
    name: 'sdpp-node-network',
    async resolveId(source, importer, options) {
      if (!/(?:^|\/)network(?:\.ts)?$/.test(source) || !importer) return null;
      const resolved = await this.resolve(source, importer, { ...options, skipSelf: true });
      if (resolved && resolved.id.replace(/\\/g, '/').toLowerCase() === webNetwork.replace(/\\/g, '/').toLowerCase()) {
        return join(here, 'src', 'node-network.ts');
      }
      return null;
    },
  }],
});
// Dependency JSDoc can include example require() calls. Keep license notices in the bundle.
await bundle.write({ file: join(here, 'dist', 'index.js'), format: 'esm', sourcemap: false,
  comments: { legal: true, annotation: true, jsdoc: false } });
await bundle.close();

execFileSync(process.execPath, [require.resolve('typescript/bin/tsc'), '-p', join(here, 'tsconfig.json')], { stdio: 'inherit' });
copyFileSync(join(here, 'build', 'types', 'libraries', 'node', 'src', 'index.d.ts'), join(here, 'dist', 'index.d.ts'));
rmSync(join(here, 'build'), { recursive: true, force: true });

for (const file of ['index.js', 'index.d.ts']) {
  const text = readFileSync(join(here, 'dist', file), 'utf8');
  const imports = [
    ...text.matchAll(/^\s*(?:import|export)\b[^\n]*?\bfrom\s*['"]([^'"]+)['"]/gm),
    ...text.matchAll(/^\s*import\s*['"]([^'"]+)['"]/gm),
    ...text.matchAll(/\b(?:require|import)\(\s*['"]([^'"]+)['"]\s*\)/g),
  ].map(m => m[1]);
  const bad = imports.filter(spec => !spec.startsWith('node:'));
  if (bad.length) throw new Error(`dist/${file} is not self-contained: ${[...new Set(bad)].join(', ')}`);
}
console.log('built dist/index.js and dist/index.d.ts');
