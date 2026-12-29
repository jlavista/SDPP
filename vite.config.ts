import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { marked, Renderer } from 'marked';
import { defineConfig, type Plugin } from 'vite';

const SITE = 'https://sdpp.net';

const DRAFTS = new Map([
  ['SDPPCORE', { prefix: 'core', docname: 'draft-lavista-sdpp-06' }],
  ['SDPPEVIDENCE', { prefix: 'evidence', docname: 'draft-lavista-sdpp-evidence-05' }],
  ['SDPPWITNESS', { prefix: 'witness', docname: 'draft-lavista-sdpp-witness-05' }],
  ['SDPPEMB', { prefix: 'embedded', docname: 'draft-lavista-sdpp-embedded-05' }],
]);

const DEFAULT_FOOTER_NOTE = 'SDPP is an individual Internet-Draft proposal (draft-lavista-sdpp-06) without IETF standard status. Reference code is BSD-3-Clause.';

const RESOURCES = [
  ['publishers.html', 'Publishers'],
  ['setup.html', 'Setup wizard'],
  ['specifications.html', 'Specifications'],
  ['downloads.html', 'Downloads'],
  ['integrations.html', 'Platform integrations'],
  ['faq.html', 'FAQ'],
  ['principles.html', 'Principles'],
  ['requirements.html', 'Requirements'],
  ['dns-vs-dnssec.html', 'DNSSEC vs unsigned DNS'],
];

const FOOTER_GROUPS: ReadonlyArray<{ heading: string; links: ReadonlyArray<{ href: string; label: string }> }> = [
  {
    heading: 'Learn',
    links: [
      { href: './', label: 'Home' },
      { href: './basics.html', label: 'How it works' },
      { href: './dns-vs-dnssec.html', label: 'DNSSEC vs. unsigned DNS' },
      { href: './demo.html', label: 'Guided demo' },
      { href: './requirements.html', label: 'Fundamental requirements' },
      { href: './principles.html', label: 'Principles' },
      { href: './history.html', label: 'History' },
      { href: './faq.html', label: 'FAQ' },
    ],
  },
  {
    heading: 'Tools',
    links: [
      { href: './setup.html', label: 'Setup wizard' },
      { href: './integrations.html', label: 'Platform plugins' },
      { href: './downloads.html', label: 'Downloads' },
      { href: './verify-file.html', label: 'Verify a file' },
      { href: './sign-file.html', label: 'Sign a file' },
      { href: './sign.html', label: 'Key &amp; DNS setup' },
      { href: './check-domain.html', label: 'Check domain' },
      { href: './rotate.html', label: 'Key rotation' },
      { href: './specifications.html#witness', label: 'Key record witnesses' },
      { href: './cli.html', label: 'Command-line tool' },
      { href: './desktop.html', label: 'Desktop app' },
      { href: './users.html', label: 'Reader guide' },
    ],
  },
  {
    heading: 'Reference',
    links: [
      { href: './publishers.html', label: 'Publishers' },
      { href: './developers.html', label: 'Developers' },
      { href: './specifications.html', label: 'Specifications' },
      { href: './verify-file.html#guide', label: 'Result guide' },
      { href: './notices/dependencies.md', label: 'Library notices' },
      { href: './privacy.html', label: 'Privacy' },
      { href: './changelog.html', label: 'Changelog' },
      { href: 'https://github.com/jlavista/SDPP', label: 'Open source on GitHub' },
      { href: 'https://github.com/jlavista/SDPP/issues', label: 'Report an issue' },
    ],
  },
];

function escapeAttr(text: string) {
  return text.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
}

function renderHeader(page: string): string {
  const home = !page || page === 'index.html';
  const current = (target: string) => page === target ? ' aria-current="page"' : '';
  const resources = RESOURCES.map(([target, label], i) =>
    `          <a href="./${target}" tabindex="0"${i === 0 ? ' autofocus' : ''}${current(target)}>${label}</a>`).join('\n');
  return `<header class="mast">
    <div class="wrap mast-inner">
      <a class="brand" href="./"><img class="brand-mark" src="/brand/sdpp-mark.svg" alt="" width="44" height="44"><img class="brand-word" src="/brand/sdpp-wordmark.svg" alt="SDPP" width="89" height="20"><span class="brand-name">Simple Domain Provenance Protocol</span></a>
      <nav aria-label="Main">
        <a href="./basics.html"${current('basics.html')}>How it works</a>
        <a href="${home ? '' : './'}#use-cases">Use cases</a>
        <a href="./developers.html"${current('developers.html')}>Developers</a>
        <button type="button" class="resources-toggle" popovertarget="site-resources">Resources</button>
        <div popover="auto" id="site-resources">
${resources}
          <a href="https://github.com/jlavista/SDPP" tabindex="0">GitHub</a>
        </div>
      </nav>
      <a class="mast-sign" href="./sign-file.html"${current('sign-file.html')}>Sign a file</a>
      <a class="launch" href="./verify-file.html"${current('verify-file.html')}>Verify a file</a>
    </div>
  </header>${home ? '' : `
  <p class="wrap draft-status">Individual Internet-Draft, not an IETF standard. Reference software has not had an independent security audit.</p>`}`;
}

function renderFooter(note?: string): string {
  const groups = FOOTER_GROUPS.map(g =>
    `      <div class="footer-group">\n        <span class="footer-heading">${g.heading}</span>\n` +
    g.links.map(l => `        <a href="${l.href}">${l.label}</a>`).join('\n') +
    '\n      </div>',
  ).join('\n');
  return `<footer class="wrap footer">
    <p class="footer-note">${note?.trim() || DEFAULT_FOOTER_NOTE}</p>
    <nav class="footer-nav" aria-label="Footer">
${groups}
    </nav>
  </footer>`;
}

// Single source of truth for the global navigation bar and site footer.
function siteChrome(): Plugin {
  return {
    name: 'sdpp-site-chrome',
    transformIndexHtml: {
      order: 'pre',
      handler(html, ctx) {
        const page = ctx.path.replace(/^\//, '');
        return html
          .replace(/<!-- integration-download: (sdpp-[\w.-]+) -->/g, (_, name: string) => {
            const bytes = statSync(join('public', 'downloads', name)).size;
            return `<td><a href="./downloads/${name}" download>${name}</a></td><td>${(bytes / 1024).toFixed(1)} KiB</td>`;
          })
          .replaceAll('<div class="table-scroll">', '<div class="table-scroll" tabindex="0" role="region" aria-label="Scrollable table">')
          .replace(/<!--\s*site-header\s*-->/g, () => renderHeader(page))
          .replace(/<!--\s*site-footer(?:\s*:\s*([\s\S]*?))?\s*-->/g, (_, note?: string) => renderFooter(note));
      },
    },
  };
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
      const canonicalPage = page === 'verify.html' ? 'verify-file.html' : page;
      const url = `${SITE}/${canonicalPage === 'index.html' ? '' : canonicalPage}`;
      const image = `${SITE}/media/sdpp-social.png`;
      const imageAlt = escapeAttr('SDPP logo: an ibex traced from a 6,000-year-old stamp seal');
      const tags = [
        page === 'verify.html' ? '<meta name="robots" content="noindex">' : '',
        page === '404.html' ? '' : `<link rel="canonical" href="${url}">`,
        '<meta property="og:type" content="website">',
        '<meta property="og:site_name" content="Simple Domain Provenance Protocol">',
        `<meta property="og:title" content="${title}">`,
        `<meta property="og:description" content="${description}">`,
        page === '404.html' ? '' : `<meta property="og:url" content="${url}">`,
        `<meta property="og:image" content="${image}">`,
        `<meta property="og:image:alt" content="${imageAlt}">`,
        '<meta name="twitter:card" content="summary_large_image">',
        ...(page === 'index.html' || !page ? [
          `<meta name="twitter:title" content="${title}">`,
          `<meta name="twitter:description" content="${description}">`,
          `<meta name="twitter:image" content="${image}">`,
          `<meta name="twitter:image:alt" content="${imageAlt}">`,
        ] : []),
      ].filter(Boolean).join('\n  ');
      return html.replace('</head>', `  ${tags}\n</head>`);
    },
  };
}

// The web tools also bundle two data files that are not npm packages; add their notices to the dependency notices.
function bundledDataNotices(): Plugin {
  return {
    name: 'sdpp-bundled-data-notices',
    apply: 'build',
    closeBundle() {
      const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
      const version = /^\/\/ VERSION: (\S+)\r?$/m.exec(read('./python/sdpp/public_suffix_list.dat'))?.[1];
      if (!version) throw new Error('python/sdpp/public_suffix_list.dat has no VERSION line');
      const notices = [
        '# Bundled data',
        'The web tools also bundle this data file, unmodified:',
        `## Public Suffix List - ${version} (MPL-2.0)`,
        'The Public Suffix List (https://publicsuffix.org/list/public_suffix_list.dat), used to find the registrable domain whose registration date is looked up. This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.',
      ];
      const file = join('dist', 'notices', 'dependencies.md');
      writeFileSync(file, `${readFileSync(file, 'utf8').trimEnd()}\n\n${notices.join('\n\n')}\n`);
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
      writeFileSync(join('dist', '.nojekyll'), '');
      const notFound = join('dist', '404.html');
      writeFileSync(notFound, readFileSync(notFound, 'utf8').replace(/(href|src)="\.\//g, '$1="/'));
      const pages = readdirSync('dist').filter(name => name.endsWith('.html') && !['404.html', 'verify.html'].includes(name)).sort();
      for (const { docname } of DRAFTS.values()) pages.push(`drafts/${docname}.html`);
      const urls = pages.map(name => `  <url><loc>${SITE}/${name === 'index.html' ? '' : name}</loc></url>`);
      writeFileSync(join('dist', 'sitemap.xml'), [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">', ...urls, '</urlset>', '',
      ].join('\n'));
    },
  };
}

const BCP14_TEXT = 'The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in BCP 14 {{RFC2119}} {{RFC8174}} when, and only when, they appear in all capitals, as shown here.';

interface DraftRef {
  key: string;
  group: 'normative' | 'informative';
  title?: string;
  target?: string;
  date?: string;
  authors: string[];
  series: string[];
}

function parseDraftRefs(frontmatter: string): Map<string, DraftRef> {
  const refs = new Map<string, DraftRef>();
  const stripQuotes = (s: string) => s.trim().replace(/^"(.*)"$/, '$1');
  let group: 'normative' | 'informative' | null = null;
  let current: DraftRef | null = null;
  let sub: 'author' | 'seriesinfo' | null = null;
  for (const raw of frontmatter.split(/\r?\n/)) {
    if (/^(normative|informative):\s*$/.test(raw)) {
      group = raw.startsWith('normative') ? 'normative' : 'informative';
      current = null;
      sub = null;
      continue;
    }
    if (/^[a-zA-Z]/.test(raw)) {
      group = null;
      current = null;
      sub = null;
      continue;
    }
    if (!group) continue;
    const entry = /^  ([\w-]+):\s*$/.exec(raw);
    if (entry) {
      current = { key: entry[1], group, authors: [], series: [] };
      refs.set(current.key, current);
      sub = null;
      continue;
    }
    if (!current) continue;
    const field = /^    ([\w-]+):(.*)$/.exec(raw);
    if (field) {
      const name = field[1], val = stripQuotes(field[2]);
      if (name === 'author' || name === 'seriesinfo') { sub = name; continue; }
      sub = null;
      if (name === 'title') current.title = val;
      else if (name === 'target') current.target = val;
      else if (name === 'date') current.date = val;
      continue;
    }
    if (sub === 'author') {
      const m = /^      -\s*(?:org|name):\s*(.+)$/.exec(raw);
      if (m) current.authors.push(stripQuotes(m[1]));
    } else if (sub === 'seriesinfo') {
      const m = /^      ([^:]+):\s*(.+)$/.exec(raw);
      if (m) current.series.push(`${m[1].trim()} ${stripQuotes(m[2])}`);
    }
  }
  return refs;
}

function renderRefsSection(refs: Map<string, DraftRef>, prefix: string): string {
  const formatItem = (r: DraftRef) => {
    const id = `${prefix}-ref-${r.key.toLowerCase()}`;
    const rfc = /^RFC(\d+)$/.exec(r.key);
    const draft = DRAFTS.get(r.key);
    const url = r.target || (rfc ? `https://www.rfc-editor.org/rfc/rfc${rfc[1]}` : draft ? `#${draft.prefix}` : '');
    const label = url ? `[${r.key}](${url})` : `[${r.key}]`;
    const parts: string[] = [];
    if (r.authors.length) parts.push(r.authors.join(', '));
    if (r.title) parts.push(`"${r.title}"`);
    if (r.series.length) parts.push(r.series.join(', '));
    if (r.date) parts.push(r.date);
    if (!parts.length && rfc) parts.push(`IETF RFC ${rfc[1]}`);
    return `- <span id="${id}">**${label}**</span> ${parts.join(', ')}.`;
  };
  const norm = [...refs.values()].filter(r => r.group === 'normative');
  const info = [...refs.values()].filter(r => r.group === 'informative');
  const out: string[] = ['# References'];
  if (norm.length) out.push('## Normative References', norm.map(formatItem).join('\n'));
  if (info.length) out.push('## Informative References', info.map(formatItem).join('\n'));
  return out.join('\n\n');
}

function readingCopy(docname: string): string {
  const draft = [...DRAFTS.values()].find(d => d.docname === docname);
  if (!draft) throw new Error(`Unknown reading copy: ${docname}`);
  const { prefix } = draft;
  const source = readFileSync(new URL(`./public/drafts/${docname}.md`, import.meta.url), 'utf8');
  const [front, abstract, middle, back] = source.split(/^--- (?:abstract|middle|back)\r?$/m);
  if (!front || !abstract || !middle || !back) throw new Error(`Missing a draft section in ${docname}`);
  const refs = parseDraftRefs(front);
  const slug = (text: string) => `${prefix}-${text.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
  const renderer = new Renderer();
  renderer.heading = function ({ depth, text, tokens }) {
    const tag = `h${depth + 2}`, id = slug(text);
    return `<${tag} id="${id}">${this.parser.parseInline(tokens)}</${tag}>\n`;
  };
  // kramdown-rfc syntax: section anchors "{#name}", cross-references "{{name}}" and the BCP 14 boilerplate.
  const sections = new Map<string, { id: string; title: string }>();
  const body = `# Abstract\n${abstract}\n${middle}\n${renderRefsSection(refs, prefix)}\n${back}`
    .replace(/^\{::boilerplate bcp14-tagged\}(\r?)$/m, `${BCP14_TEXT}$1`)
    .replace(/^(#+ )(.+?) \{#([\w-]+)\}(\r?)$/gm, (_, hashes: string, title: string, anchor: string, cr: string) => {
      sections.set(anchor, { id: slug(title), title });
      return `${hashes}${title}${cr}`;
    })
    .replace(/\{\{([\w-]+)\}\}/g, (_, key: string) => {
      const section = sections.get(key);
      if (section) return `[${section.title}](#${section.id})`;
      const rfc = /^RFC(\d+)$/.exec(key);
      if (rfc) return `[${key}](https://www.rfc-editor.org/rfc/rfc${rfc[1]})`;
      const companion = DRAFTS.get(key);
      if (companion) return `[${key}](#${companion.prefix})`;
      if (refs.has(key)) return `[${key}](#${prefix}-ref-${key.toLowerCase()})`;
      throw new Error(`Unresolved reference ${key} in ${docname}`);
    });
  return marked.parse(body, { renderer, async: false });
}

export default defineConfig({
  base: './',
  plugins: [siteChrome(), {
    name: 'sdpp-draft-reading-copies',
    transformIndexHtml(html) {
      return html.replace(/<!-- reading-copy: ([\w-]+) -->/g, (_, docname: string) => readingCopy(docname));
    },
  }, socialMeta(), bundledDataNotices(), outputGuard()],
  build: {
    target: 'es2022',
    rolldownOptions: { input: ['index.html', 'setup.html', 'integrations.html', 'verify-file.html', 'check-domain.html', 'sign.html', 'sign-file.html', 'cli.html', 'desktop.html', 'downloads.html', 'rotate.html', 'verify.html', 'demo.html', 'basics.html', 'dns-vs-dnssec.html', 'requirements.html', 'principles.html', 'history.html', 'faq.html', 'publishers.html', 'users.html', 'developers.html', 'specifications.html', 'privacy.html', 'changelog.html', '404.html'] },
    license: { fileName: 'notices/dependencies.md' },
  },
});
