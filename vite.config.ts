import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { marked, Renderer } from 'marked';
import { defineConfig, type Plugin } from 'vite';

const SITE = 'https://sdpp.net';

function escapeAttr(text: string) {
  return text.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
}

// Canonical URL and link-preview tags, derived from each page's own <title> and description.
function socialMeta(): Plugin {
  return {
    name: 'sdpp-social-meta',
    transformIndexHtml(html, ctx) {
      const title = /<title>([^<]*)<\/title>/.exec(html)?.[1];
      const description = /<meta name="description" content="([^"]*)">/.exec(html)?.[1];
      if (!title || !description) throw new Error(`${ctx.path} needs a <title> and a meta description`);
      const page = ctx.path.replace(/^\//, '');
      const url = `${SITE}/${page === 'index.html' ? '' : page}`;
      const tags = [
        page === '404.html' ? '' : `<link rel="canonical" href="${url}">`,
        '<meta property="og:type" content="website">',
        '<meta property="og:site_name" content="Simple Domain Provenance Protocol">',
        `<meta property="og:title" content="${title}">`,
        `<meta property="og:description" content="${description}">`,
        page === '404.html' ? '' : `<meta property="og:url" content="${url}">`,
        `<meta property="og:image" content="${SITE}/media/sdpp-social.png">`,
        `<meta property="og:image:alt" content="${escapeAttr('SDPP logo: an ibex traced from a 6,000-year-old stamp seal')}">`,
        '<meta name="twitter:card" content="summary_large_image">',
      ].filter(Boolean).join('\n  ');
      return html.replace('</head>', `  ${tags}\n</head>`);
    },
  };
}

// Published files must be byte-exact; fail the build if a labelling tool has rewritten any of them.
function outputGuard(): Plugin {
  return {
    name: 'sdpp-output-guard',
    apply: 'build',
    closeBundle() {
      const walk = (dir: string): string[] => readdirSync(dir).flatMap(name => {
        const path = join(dir, name);
        return statSync(path).isDirectory() ? walk(path) : [path];
      });
      for (const file of walk('dist')) {
        if (readFileSync(file).includes('MSIP_Label')) {
          throw new Error(`${file} contains Microsoft Purview label metadata; it was rewritten after creation. Rebuild outside synced folders.`);
        }
      }
      // GitHub Pages serves 404.html at any path, so its links must be root-relative.
      const notFound = join('dist', '404.html');
      writeFileSync(notFound, readFileSync(notFound, 'utf8').replace(/(href|src)="\.\//g, '$1="/'));
    },
  };
}

function readingCopy(docname: string): string {
  const source = readFileSync(new URL(`./public/drafts/${docname}.md`, import.meta.url), 'utf8');
  const [, abstract, middle, back] = source.split(/^--- (?:abstract|middle|back)\r?$/m);
  if (!abstract || !middle || !back) throw new Error(`Missing a draft section in ${docname}`);
  const prefix = docname.includes('-pdf-') ? 'pdf' : 'core';
  const renderer = new Renderer();
  renderer.heading = function ({ depth, text, tokens }) {
    const tag = `h${depth + 2}`, id = `${prefix}-${text.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
    return `<${tag} id="${id}">${this.parser.parseInline(tokens)}</${tag}>\n`;
  };
  const body = `# Abstract\n${abstract}\n${middle}\n${back}`.replace(/\{\{([\w-]+)\}\}/g, (_, key: string) => {
    const rfc = /^RFC(\d+)$/.exec(key);
    if (rfc) return `[${key}](https://www.rfc-editor.org/rfc/rfc${rfc[1]})`;
    if (key === 'SDPPPDF' || key === 'SDPPCORE') return `[${key}](#${key === 'SDPPPDF' ? 'pdf' : 'core'})`;
    return `[${key}]`;
  });
  return marked.parse(body, { renderer, async: false });
}

export default defineConfig({
  base: './',
  plugins: [{
    name: 'sdpp-draft-reading-copies',
    transformIndexHtml(html) {
      return html.replace(/<!-- reading-copy: (draft-lavista-sdpp(?:-pdf)?-\d{2}) -->/g, (_, docname: string) => readingCopy(docname));
    },
  }, socialMeta(), outputGuard()],
  build: {
    target: 'es2022',
    rolldownOptions: { input: ['index.html', 'verify-file.html', 'check-domain.html', 'sign.html', 'rotate.html', 'verify.html', 'demo.html', 'basics.html', 'principles.html', 'history.html', 'faq.html', 'publishers.html', 'users.html', 'developers.html', 'specifications.html', '404.html'] },
    license: { fileName: 'notices/dependencies.md' },
  },
});
