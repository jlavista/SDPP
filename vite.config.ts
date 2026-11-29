import { readFileSync } from 'node:fs';
import { marked, Renderer } from 'marked';
import { defineConfig } from 'vite';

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
  }],
  build: {
    target: 'es2022',
    rolldownOptions: { input: ['index.html', 'verify-file.html', 'check-domain.html', 'sign.html', 'rotate.html', 'verify.html', 'demo.html', 'basics.html', 'principles.html', 'history.html', 'faq.html', 'publishers.html', 'users.html', 'developers.html', 'specifications.html'] },
    license: { fileName: 'notices/dependencies.md' },
  },
});
