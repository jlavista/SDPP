import {
  algorithmLabel, DEFAULT_ALGORITHM, fingerprint, FormatError, httpsKeyUrl, httpsRecordLine, httpsRecordProblem,
  keyFileStem, owner, parsePublicKeyLine, PublicationIndex, publicKeyLine, publicKeyUrl, revocationLine,
  utf8, type Algorithm,
} from './core';
import {
  dnsZones, pubFinding, publicRecordFinding, retirement, suggestedDnsHost, verdict,
  witnessFileWarning,
} from './domain-helpers';
import { wireCopyButton } from './clipboard';
import { download, el, element } from './dom';
import { diagnoseAgreement, endpoints, type ClassifiedDns } from './doh';
import {
  exportPrivateKey, generateKey, keyFileLabel, loadKeyFile, MAX_KEY_FILE, publicKeyOf,
} from './keyfile';
import { inspectPublicKeyFile, inspectPublisherHttps, type HttpsCheck } from './network';
import { inputDomain, signerName } from './results';
import { appendPermaLinks, provider } from './verifier-ui';
import type { Assessment } from './witness';
import { checkRelayedRecord } from './witness-relay';

type Step = 1 | 2 | 3 | 4;

interface WizardState {
  domain: string;
  selector: string;
  algorithm: Algorithm;
  ownerName: string;
  keyLine: string;
  ph: string;
  stem: string;
  httpsLine: string;
  pubLine: string;
  zoneLine: string;
  revLine: string;
  hasGeneratedPem: boolean;
  pemDownloaded: boolean;
  dnsState: 'unknown' | 'secure' | 'insecure' | 'indeterminate';
  dnsMatched: boolean;
}

function code(text: string) {
  return element('code', text);
}

export { suggestedDnsHost };

function hostGuide(host: string, domain: string, stem: string): { note: string; title?: string; snippet?: string } {
  const txtPath = `.well-known/sdpp/${stem}.txt`;
  const pubPath = `.well-known/sdpp/${stem}.pub`;
  switch (host) {
    case 'static':
      return {
        note: `Place the public files in your published site folder. On GitHub Pages, put an empty .nojekyll file at the root so Jekyll does not skip folders starting with a dot.`,
      };
    case 'cf-netlify':
      return {
        note: `Place the public files under .well-known/sdpp/ in your site's output folder. To allow direct browser checks, add a _headers file at the site root:`,
        title: '_headers (site root)',
        snippet: `/.well-known/sdpp/*\n  Content-Type: text/plain; charset=utf-8\n  Access-Control-Allow-Origin: *`,
      };
    case 'azure':
      return {
        note: `Place the public files under .well-known/sdpp/ in your app output folder, and add this route to staticwebapp.config.json:`,
        title: 'staticwebapp.config.json',
        snippet: JSON.stringify({
          routes: [{
            route: '/.well-known/sdpp/*',
            headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Access-Control-Allow-Origin': '*' },
          }],
        }, null, 2),
      };
    case 'nginx':
      return {
        note: `Publish under .well-known/sdpp/ in your web root and add this block to your ${domain} server config:`,
        title: 'nginx',
        snippet: `location ^~ /.well-known/sdpp/ {\n  default_type text/plain;\n  add_header Access-Control-Allow-Origin "*" always;\n}`,
      };
    case 'apache':
      return {
        note: `Publish under .well-known/sdpp/ in your document root, and add a .htaccess file inside .well-known/sdpp/:`,
        title: '.well-known/sdpp/.htaccess',
        snippet: `ForceType text/plain\nHeader set Access-Control-Allow-Origin "*"`,
      };
    case 'caddy':
      return {
        note: `Publish under .well-known/sdpp/ in your site root and add this matcher to your ${domain} block:`,
        title: 'Caddyfile',
        snippet: `handle /.well-known/sdpp/* {\n  header Content-Type "text/plain; charset=utf-8"\n  header Access-Control-Allow-Origin "*"\n  file_server\n}`,
      };
    default:
      return { note: `For witnesses, serve ${txtPath} from your website root. ${pubPath} is optional.` };
  }
}

function makeCard(kind: 'verified' | 'invalid' | 'warn' | 'other', title: string, ...body: (Node | string)[]) {
  const sec = document.createElement('section');
  const heading = element('strong', title);
  heading.dataset.kind = kind;
  sec.append(heading);
  for (const item of body) {
    sec.append(typeof item === 'string' ? element('p', item) : item);
  }
  return sec;
}

function compareBlock(expected: string, found: string) {
  const details = document.createElement('details');
  details.open = true;
  details.append(element('summary', 'Compare expected vs found'));
  const p1 = document.createElement('p');
  p1.className = 'domain-line';
  p1.append('Expected: ', code(expected));
  const p2 = document.createElement('p');
  p2.className = 'domain-line';
  p2.append('Found in DNS: ', code(found));
  details.append(p1, p2);
  return details;
}

export function wireSetupWizard() {
  const domainInput = el<HTMLInputElement>('w-domain');
  const selectorInput = el<HTMLInputElement>('w-selector');
  const pass1Input = el<HTMLInputElement>('w-pass1');
  const pass2Input = el<HTMLInputElement>('w-pass2');
  const algSelect = el<HTMLSelectElement>('w-alg');
  const createBtn = el<HTMLButtonElement>('w1-create');
  const w1Form = el<HTMLFormElement>('w1-form');
  const w1Status = el('w1-status');
  const w1Ready = el('w1-ready');
  const w1ReadyTitle = el('w1-ready-title');
  const w1ReadyNote = el('w1-ready-note');
  const w1PemActions = el('w1-pem-actions');
  const dlPem = el<HTMLAnchorElement>('w-dl-pem');
  const pemSavedBadge = el('w-pem-saved-badge');
  const dlReminder = el('w1-download-reminder');
  const existingBox = el<HTMLDetailsElement>('w1-existing-box');
  const existingPemInput = el<HTMLInputElement>('w-existing-pem');
  const existingPassWrap = el('w-existing-pass-wrap');
  const existingPassInput = el<HTMLInputElement>('w-existing-pass');
  const existingPubInput = el<HTMLTextAreaElement>('w-existing-pub');

  const w3Result = el('w3-result');
  const w3Recheck = el<HTMLButtonElement>('w3-recheck');
  const w3Next = el<HTMLButtonElement>('w3-next');
  const w4Host = el<HTMLSelectElement>('w4-host');
  const w4Witnesses = el<HTMLInputElement>('w4-witnesses');
  const w4Verify = el<HTMLButtonElement>('w4-verify');
  const w4VerifyResult = el('w4-verify-result');
  const w4Done = el('w4-done');

  const panels: Record<Step, HTMLElement> = {
    1: el('wizard-step-1'),
    2: el('wizard-step-2'),
    3: el('wizard-step-3'),
    4: el('wizard-step-4'),
  };
  const stepBtns: Record<Step, HTMLButtonElement> = {
    1: el<HTMLButtonElement>('step-nav-1'),
    2: el<HTMLButtonElement>('step-nav-2'),
    3: el<HTMLButtonElement>('step-nav-3'),
    4: el<HTMLButtonElement>('step-nav-4'),
  };
  const stepHeadings: Record<Step, HTMLElement> = {
    1: el('w1-title'),
    2: el('w2-title'),
    3: el('w3-title'),
    4: el('w4-title'),
  };

  let state: WizardState | null = null;
  const exported = new PublicationIndex();
  let currentStep: Step = 1;
  let pendingPemBytes: Uint8Array | null = null;
  let hostSnippet = '';

  const params = new URLSearchParams(window.location.search);
  if (params.get('domain')) domainInput.value = params.get('domain')!;
  if (params.get('selector')) selectorInput.value = params.get('selector')!;

  function readIdentity(): { domain: string; selector: string; ownerName: string } {
    const domain = inputDomain(domainInput.value);
    const selector = selectorInput.value.trim().toLowerCase();
    if (!selector) throw new Error('Enter a short key name (for example, press1).');
    const ownerName = owner(domain, selector);
    domainInput.value = domain;
    selectorInput.value = selector;
    return { domain, selector, ownerName };
  }

  function updateStepper() {
    for (const s of [1, 2, 3, 4] as Step[]) {
      const btn = stepBtns[s];
      const active = s === currentStep;
      const done = state !== null && (s < currentStep || (s === 3 && state.dnsMatched));
      btn.disabled = s > 1 && state === null;
      btn.dataset.done = done ? 'true' : 'false';
      if (active) btn.setAttribute('aria-current', 'step');
      else btn.removeAttribute('aria-current');
      panels[s].hidden = !active;
    }
  }

  function refreshHostGuide() {
    if (!state) return;
    const guide = hostGuide(w4Host.value, state.domain, state.stem);
    el('w4-host-note').textContent = guide.note;
    const wrap = el('w4-host-code-wrap');
    if (guide.snippet) {
      hostSnippet = guide.snippet;
      el('w4-host-code-title').textContent = guide.title ?? 'Configuration';
      el('w4-host-code').textContent = guide.snippet;
      wrap.hidden = false;
    } else {
      hostSnippet = '';
      wrap.hidden = true;
    }
  }

  const dnsZone = el<HTMLSelectElement>('w2-zone');
  dnsZone.addEventListener('change', populateStepOutputs);

  function populateStepOutputs() {
    if (!state) return;
    const { domain, selector, ownerName, keyLine, ph, stem, httpsLine, pubLine, zoneLine, revLine, dnsState } = state;
    const { shortHost, fullHost, hint } = suggestedDnsHost(domain, selector, dnsZone.value);

    // Step 2: DNS
    el('w2-domain-label').textContent = domain;
    el('w2-host-short').textContent = shortHost;
    el('w2-host-hint').textContent = hint;
    el('w2-txt-value').textContent = keyLine;
    el('w2-host-full').textContent = fullHost;
    el('w2-tip-godaddy').textContent = shortHost;
    el('w2-tip-cf').textContent = shortHost;
    el('w2-tip-nc').textContent = shortHost;
    el('w2-zone-line').textContent = zoneLine;

    // Step 3: DNS check header
    el('w3-owner-label').textContent = ownerName;

    // Step 4: Website files
    const dnssecActive = dnsState === 'secure' && state.dnsMatched;
    el('w4-dnssec-note').hidden = !dnssecActive;
    el('w4-unsigned').hidden = dnssecActive;
    el('w4-dnssec-pub').textContent = `${stem}.pub`;
    const intro = el('w4-intro');
    if (dnssecActive) {
      intro.replaceChildren(
        'Your DNS is already protected by DNSSEC. If you also want audit tools to find your public key, place ',
        code(`${stem}.pub`),
        ' inside ',
        code('.well-known/sdpp/'),
        ':',
      );
    } else {
      intro.replaceChildren(
        'For unsigned DNS, publish the .txt file labeled with your domain and selector in ',
        code('.well-known/sdpp/'),
        ' at the root of your website. The .pub file is optional:',
      );
    }

    const txtNote = dnssecActive ? 'optional (DNSSEC is active)' : 'required for unsigned DNS';
    el('w4-tree').textContent =
      `your-website-root/\n` +
      `└── .well-known/\n` +
      `    └── sdpp/\n` +
      `        ├── ${stem}.txt   (${txtNote})\n` +
      `        └── ${stem}.pub   (optional, for audits)`;

    el('w4-txt-name').textContent = `${stem}.txt`;
    const txtBadge = el('w4-txt-badge');
    txtBadge.textContent = dnssecActive ? 'Optional (DNSSEC)' : 'Required for unsigned DNS';
    const witnessCommand = `sdpp witness save --domain ${domain} --selector ${selector} --ph ${ph}`;
    el('w4-witness-command').textContent = witnessCommand;
    el('w4-rev-command').textContent = witnessCommand;
    txtBadge.classList.toggle('wizard-pill-muted', dnssecActive);
    el('w4-txt-url').textContent = httpsKeyUrl(domain, selector, ph);
    el('w-dl-txt').textContent = `Download ${stem}.txt`;
    download('w-dl-txt', `${stem}.txt`, utf8.encode(`${httpsLine}\n`));

    el('w4-pub-name').textContent = `${stem}.pub`;
    el('w4-pub-url').textContent = publicKeyUrl(domain, selector, ph);
    el('w-dl-pub').textContent = `Download ${stem}.pub`;
    download('w-dl-pub', `${stem}.pub`, utf8.encode(`${pubLine}\n`));

    el('w4-rev-url').textContent = httpsKeyUrl(domain, selector, ph);
    el('w4-dns-rev-line').textContent = revLine;
    el('w4-rev-line').textContent = httpsRecordLine(domain, selector, revLine);
    el('w4-done-domain').textContent = domain;
    el('w4-done-pem').textContent = `${selector}.pem`;
    const q = `?domain=${encodeURIComponent(domain)}&selector=${encodeURIComponent(selector)}`;
    el<HTMLAnchorElement>('w4-checker-link').href = `./check-domain.html${q}`;

    refreshHostGuide();
  }

  function goToStep(step: Step, focusHeading = true) {
    if (step > 1 && !state) return;
    currentStep = step;
    populateStepOutputs();
    updateStepper();
    if (focusHeading) stepHeadings[step].focus();
    if (step === 3) void runDnsCheck();
  }

  function setWizardKey(
    domain: string, selector: string, ownerName: string, algorithm: Algorithm, publicKey: Uint8Array,
    pemText: string | null, ph = fingerprint(publicKey),
  ) {
    const keyLine = `v=SDPP1; a=${algorithm}; ph=${ph}`;
    const httpsLine = httpsRecordLine(domain, selector, keyLine);
    exported.check({ domain, selector, algorithm, fingerprint: ph });
    dnsZone.replaceChildren(...dnsZones(domain).map(zone => new Option(zone, zone)));
    state = {
      domain,
      selector,
      algorithm,
      ownerName,
      keyLine,
      ph,
      stem: keyFileStem(ph),
      httpsLine,
      pubLine: publicKeyLine(domain, selector, publicKey),
      zoneLine: `${ownerName}. 300 IN TXT "${keyLine}"`,
      revLine: revocationLine(algorithm),
      hasGeneratedPem: pemText !== null,
      pemDownloaded: pemText === null,
      dnsState: 'unknown',
      dnsMatched: false,
    };
    w1Status.replaceChildren();
    w3Result.replaceChildren();
    w4VerifyResult.replaceChildren();
    w4Done.hidden = true;
    dlReminder.hidden = true;

    if (pemText) {
      download('w-dl-pem', `${selector}.pem`, utf8.encode(pemText));
      dlPem.textContent = `Download ${selector}.pem (private key)`;
      w1PemActions.hidden = false;
      pemSavedBadge.hidden = true;
      w1ReadyTitle.replaceChildren(element('strong', `${algorithmLabel(algorithm)} key created in your browser.`));
      w1ReadyNote.textContent = `Download ${selector}.pem now and store it somewhere private (never upload it to your website).`;
    } else {
      w1PemActions.hidden = true;
      w1ReadyTitle.replaceChildren(element('strong', `Existing ${algorithmLabel(algorithm)} key loaded.`));
      w1ReadyNote.textContent = `Your DNS record and website files for ${domain} (${selector}) are ready.`;
    }
    w1Ready.hidden = false;
    populateStepOutputs();
    updateStepper();
  }

  // Step 1: Generate new key
  w1Form.addEventListener('submit', event => {
    event.preventDefault();
    void (async () => {
      w1Status.replaceChildren();
      try {
        const { domain, selector, ownerName } = readIdentity();
        const pass1 = pass1Input.value;
        const pass2 = pass2Input.value;
        if (pass1.length < 8) throw new Error('Choose a passphrase of at least 8 characters to protect your private key.');
        if (pass1 !== pass2) throw new Error('The two passphrases do not match.');
        const alg = (algSelect.value === 'mldsa65' ? 'mldsa65' : DEFAULT_ALGORITHM) as Algorithm;

        createBtn.disabled = true;
        w1Status.replaceChildren(element('p', 'Creating your post-quantum key\u2026'));
        await new Promise(resolve => setTimeout(resolve, 10));

        const key = generateKey(alg);
        const pubKey = publicKeyOf(key);
        let pemText: string;
        try {
          pemText = await exportPrivateKey(key, domain, selector, pass1);
        } finally {
          // Wipe the unencrypted private seed immediately after producing the encrypted PEM.
          key.seed.fill(0);
        }
        pass1Input.value = '';
        pass2Input.value = '';
        setWizardKey(domain, selector, ownerName, alg, pubKey, pemText);
        dlPem.focus();
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        w1Status.replaceChildren(makeCard('invalid', 'Could not create key', msg));
      } finally {
        createBtn.disabled = false;
      }
    })();
  });

  dlPem.addEventListener('click', () => {
    if (!state) return;
    state.pemDownloaded = true;
    pemSavedBadge.hidden = false;
    dlReminder.hidden = true;
  });

  el('w1-next').addEventListener('click', () => {
    if (!state) return;
    if (state.hasGeneratedPem && !state.pemDownloaded) {
      dlReminder.hidden = false;
      dlPem.focus();
      return;
    }
    goToStep(2);
  });

  el('w1-skip-dl').addEventListener('click', () => {
    if (!state) return;
    state.pemDownloaded = true;
    dlReminder.hidden = true;
    goToStep(2);
  });

  // Step 1: Load existing .pem or .pub
  const showKeyError = (error: unknown) =>
    w1Status.replaceChildren(makeCard('invalid', 'Could not load key', error instanceof Error ? error.message : String(error)));

  async function unlockExistingPem(bytes: Uint8Array, passphrase: string) {
    w1Status.replaceChildren();
    try {
      const { domain, selector, key } = await loadKeyFile(bytes, passphrase);
      const pub = publicKeyOf(key);
      key.seed.fill(0);
      existingPassWrap.hidden = true;
      existingPassInput.value = '';
      pendingPemBytes = null;
      existingBox.open = false;
      domainInput.value = domain;
      selectorInput.value = selector;
      setWizardKey(domain, selector, owner(domain, selector), key.algorithm, pub, null);
      goToStep(2);
    } catch (error) {
      showKeyError(error);
    }
  }

  existingPemInput.addEventListener('change', () => {
    const file = existingPemInput.files?.[0];
    pendingPemBytes = null;
    existingPassWrap.hidden = true;
    if (!file) return;
    if (file.size > MAX_KEY_FILE) {
      w1Status.replaceChildren(makeCard('invalid', 'File too large', 'A private key file should be a small .pem file.'));
      return;
    }
    void file.arrayBuffer().then(buf => {
      if (existingPemInput.files?.[0] !== file) return;
      const bytes = new Uint8Array(buf);
      const { domain, selector, encrypted } = keyFileLabel(bytes);
      if (encrypted) {
        pendingPemBytes = bytes;
        existingPassWrap.hidden = false;
        existingPassInput.value = '';
        existingPassInput.focus();
        w1Status.replaceChildren(element('p', `This key signs as ${signerName(domain, selector)}. Enter its passphrase, then click Unlock key.`));
      } else {
        void unlockExistingPem(bytes, '');
      }
    }).catch(showKeyError);
  });

  el('w-existing-unlock').addEventListener('click', () => {
    if (!pendingPemBytes) return;
    void unlockExistingPem(pendingPemBytes, existingPassInput.value);
  });

  el('w-existing-use-pub').addEventListener('click', () => {
    w1Status.replaceChildren();
    try {
      const { domain, selector, ownerName } = readIdentity();
      const text = existingPubInput.value.replace(/\n$/, '');
      if (!text) throw new Error('Paste the full contents of your .pub file first.');
      const pub = parsePublicKeyLine(text);
      if (pub.domain !== domain) throw new FormatError('Public key domain mismatch. Check the signing domain.');
      if (pub.selector !== selector) throw new FormatError('Public key selector mismatch. Check the key name.');
      setWizardKey(domain, selector, ownerName, pub.algorithm, pub.publicKey, null, pub.fingerprint);
      existingBox.open = false;
      goToStep(2);
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      w1Status.replaceChildren(makeCard('invalid', 'Could not read public key', msg));
    }
  });

  // Step 2: Copy buttons & navigation
  wireCopyButton(el<HTMLButtonElement>('w2-copy-short'), () => el('w2-host-short').textContent ?? '', el('w2-host-short'));
  wireCopyButton(el<HTMLButtonElement>('w2-copy-value'), () => state?.keyLine ?? '', el('w2-txt-value'));
  wireCopyButton(el<HTMLButtonElement>('w2-copy-full'), () => state?.ownerName ?? '', el('w2-host-full'));
  wireCopyButton(el<HTMLButtonElement>('w2-copy-zone'), () => state?.zoneLine ?? '', el('w2-zone-line'));

  el('w2-back').addEventListener('click', () => goToStep(1));
  el('w2-next').addEventListener('click', () => goToStep(3));

  // Step 3: Live DNS check
  async function runDnsCheck() {
    if (!state) return;
    const current = state;
    current.dnsState = 'unknown';
    current.dnsMatched = false;
    delete w3Next.dataset.conflict;
    w4Done.hidden = true;
    w4VerifyResult.replaceChildren();
    w3Recheck.disabled = true;
    w3Result.replaceChildren(element('p', `Checking DNS for ${current.ownerName}\u2026`));
    try {
      if (/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(current.domain)) {
        w3Result.replaceChildren(makeCard(
          'warn',
          'Local domain cannot be checked over public DNS',
          'You can still continue to Step 4 to download your website files.',
        ));
        w3Next.textContent = 'Continue to website files \u2192';
        return;
      }
      const activeProvider = provider();
      const dns = await diagnoseAgreement(current.ownerName, activeProvider);
      if (state !== current) return;
      renderDnsCheck(current, dns, endpoints[activeProvider]);
    } catch (error) {
      if (state !== current) return;
      const msg = error instanceof Error ? error.message : String(error);
      w3Result.replaceChildren(makeCard('warn', 'Could not reach the DNS resolver', `${msg} Check your internet connection or try another resolver.`));
      w3Next.textContent = 'Continue to website files anyway \u2192';
    } finally {
      w3Recheck.disabled = false;
    }
  }

  function renderDnsCheck(current: WizardState, dns: ClassifiedDns, resolverUrl: string) {
    const { diag, key, dnsError } = dns;
    const { shortHost } = suggestedDnsHost(current.domain, current.selector, dnsZone.value);
    current.dnsState = diag.state;
    current.dnsMatched = false;

    if (diag.problem) {
      w3Result.replaceChildren(makeCard('invalid', 'Could not establish three matching DNS answers', diag.problem));
      w3Next.textContent = 'Continue to website files anyway \u2192';
      updateStepper();
      return;
    }
    if (diag.rcode === 'NXDOMAIN' || !key) {
      const detail = diag.rcode === 'NXDOMAIN'
        ? `No TXT record was found at ${current.ownerName} yet. New DNS records usually take 1\u20135 minutes to appear.`
        : `${dnsError ?? 'No matching SDPP TXT record found yet.'}`;
      const tip = document.createElement('p');
      tip.append('Double-check that your DNS Name is ', code(shortHost), ` (not `, code(`${shortHost}.${current.domain}`), ' twice), then click Check DNS again.');
      w3Result.replaceChildren(makeCard('warn', 'Not visible in DNS yet', detail, tip, element('p', `Checked via ${resolverUrl}.`)));
      w3Next.textContent = 'Continue to website files anyway \u2192';
      updateStepper();
      return;
    }

    if (diag.state === 'indeterminate') {
      w3Result.replaceChildren(makeCard(
        'invalid',
        'DNSSEC validation problem on this domain',
        `A record was found at ${current.ownerName}, but DNSSEC validation failed. Fix DNSSEC at your registrar or DNS provider before continuing.`,
      ));
      w3Next.textContent = 'Continue to website files \u2192';
      updateStepper();
      return;
    }

    if (key.line !== current.keyLine) {
      const cutoff = key.fingerprint === current.ph && key.algorithm === current.algorithm ? retirement(key) : undefined;
      w3Result.replaceChildren(makeCard(
        'invalid',
        cutoff ? 'DNS has a retirement cutoff for this key' : 'DNS record found, but it does not match this key',
        cutoff ? `${cutoff.summary} Do not remove or change the cutoff.` :
          'Do not overwrite an existing selector. Check that you chose the right key, or use a new selector in Step 1.',
        compareBlock(current.keyLine, key.line),
      ));
      w3Next.textContent = 'Choose a new selector';
      w3Next.dataset.conflict = 'true';
      updateStepper();
      return;
    }

    current.dnsMatched = true;
    if (diag.state === 'secure') {
      w3Result.replaceChildren(makeCard(
        'verified',
        'DNS verified (DNSSEC) \u2014 your domain is ready!',
        `Your TXT record at ${current.ownerName} matches your key and is protected by DNSSEC. You do not need to upload website files (Step 4 is optional if you want to publish ${current.stem}.pub too).`,
      ));
      w3Next.textContent = 'Next: Finish & optional file \u2192';
    } else {
      w3Result.replaceChildren(makeCard(
        'verified',
        'DNS record found and matches your key!',
        `Three independent resolvers agree on the unsigned record for ${current.domain}. To finish setup, publish the labeled .txt file on your website, then confirm a matching archive capture.`,
      ));
      w3Next.textContent = 'Next: Website files and witness \u2192';
    }
    populateStepOutputs();
    updateStepper();
  }

  w3Recheck.addEventListener('click', () => void runDnsCheck());
  el<HTMLSelectElement>('provider').addEventListener('change', () => {
    if (currentStep === 3) void runDnsCheck();
  });
  el('w3-back').addEventListener('click', () => goToStep(2));
  w3Next.addEventListener('click', () => goToStep(w3Next.dataset.conflict ? 1 : 4));

  // Step 4: Website files, hosting guide & final live verification
  for (const id of ['w-dl-txt', 'w-dl-pub', 'w4-copy-txt', 'w4-copy-pub']) {
    el(id).addEventListener('click', () => {
      if (state) exported.check({ domain: state.domain, selector: state.selector, algorithm: state.algorithm, fingerprint: state.ph }, true);
    });
  }
  wireCopyButton(el<HTMLButtonElement>('w4-copy-txt'), () => state ? `${state.httpsLine}\n` : '');
  wireCopyButton(el<HTMLButtonElement>('w4-copy-pub'), () => state ? `${state.pubLine}\n` : '');
  wireCopyButton(el<HTMLButtonElement>('w4-copy-host-code'), () => hostSnippet, el('w4-host-code'));
  wireCopyButton(el<HTMLButtonElement>('w4-copy-rev'), () => `${el('w4-rev-line').textContent}\n`, el('w4-rev-line'));

  w4Host.addEventListener('change', refreshHostGuide);
  w4Witnesses.addEventListener('change', () => {
    w4VerifyResult.replaceChildren();
    w4Done.hidden = true;
  });

  w4Verify.addEventListener('click', () => {
    if (!state) return;
    const current = state;
    void (async () => {
      w4Verify.disabled = w4Witnesses.disabled = true;
      w4Done.hidden = true;
      w4VerifyResult.replaceChildren(element('p', `Checking DNS and HTTPS for ${current.domain}\u2026`));
      try {
        const activeProvider = provider();
        const dns = await diagnoseAgreement(current.ownerName, activeProvider);
        const classified = dns.diag.state !== 'indeterminate' && !!dns.key;
        if (state !== current) return;
        current.dnsState = dns.diag.state;
        current.dnsMatched = classified && dns.key?.line === current.keyLine;
        populateStepOutputs();
        const unsigned = current.dnsMatched && dns.diag.state === 'insecure';
        if (unsigned) w4VerifyResult.textContent = 'Three resolvers agree. Checking the website files...';
        const [https, pubCheck, record] = await Promise.all([
          unsigned ? inspectPublisherHttps(current.domain, current.selector, current.ph) : undefined,
          current.dnsMatched ? inspectPublicKeyFile(current.domain, current.selector, current.ph) : undefined,
          unsigned && w4Witnesses.checked ? checkRelayedRecord(current.domain, current.selector, current.keyLine) : undefined,
        ]);
        if (state !== current) return;
        renderFinalCheck(current, dns, https, pubCheck, record);
      } catch (error) {
        if (state !== current) return;
        const msg = error instanceof Error ? error.message : String(error);
        w4VerifyResult.replaceChildren(makeCard('warn', 'Could not complete check', msg));
      } finally {
        w4Verify.disabled = w4Witnesses.disabled = false;
      }
    })();
  });

  function renderFinalCheck(
    current: WizardState,
    dns: ClassifiedDns,
    https: HttpsCheck | undefined,
    pubCheck: HttpsCheck | undefined,
    record: Assessment | undefined,
  ) {
    const pub = pubFinding(dns, pubCheck);
    const v = verdict(dns, https, pub, current.domain, current.selector, current.ownerName, record);
    const matchesOurKey = !!dns.key && dns.key.line === current.keyLine;

    const list = document.createElement('ul');
    list.className = 'wizard-checklist';
    const addRow = (ok: 'ok' | 'warn' | 'fail', label: string, text: string) => {
      const li = document.createElement('li');
      li.dataset.status = ok;
      li.append(element('strong', `${label}: `), text);
      list.append(li);
      return li;
    };

    // 1. DNS row
    if (dns.diag.state === 'indeterminate') {
      addRow('fail', 'DNS record', dns.diag.problem ?? 'DNSSEC validation failed on this domain.');
    } else if (!dns.key) {
      addRow('fail', 'DNS record', `Not found at ${current.ownerName}. Check Step 2.`);
    } else if (!matchesOurKey) {
      addRow('fail', 'DNS record', 'Found a different key than the one created in Step 1.');
    } else {
      addRow('ok', 'DNS record', dns.diag.state === 'secure' ? 'Live and DNSSEC-verified.' : 'Live and matches your key.');
    }

    // 2. HTTPS .txt row
    const website = `Website ${current.stem}.txt`;
    if (dns.diag.state === 'secure') {
      addRow('ok', website, 'Not needed (DNSSEC is active).');
    } else if (!current.dnsMatched) {
      addRow('warn', website, 'Waiting for a matching DNS record first.');
    } else if (https?.ok && https.body && dns.key) {
      const problem = httpsRecordProblem(https.body, current.domain, current.selector, dns.key);
      if (problem) {
        addRow('fail', website, `${problem}. Conflicting file at this URL. Check the existing record before replacing anything.`);
      } else {
        const warning = witnessFileWarning(https);
        addRow(warning ? 'warn' : 'ok', website, warning || 'Live and matches your domain, selector and DNS record.');
      }
    } else {
      const why = (https?.reason ?? 'Not reachable yet.') + (https?.hint ? ` ${https.hint}` : '');
      addRow('fail', website, why);
    }

    // 3. Optional .pub row
    const audit = `Public key ${current.stem}.pub`;
    const pubConflict = pubCheck?.ok && pub.kind !== 'verified';
    if (pub.kind === 'verified') {
      addRow('ok', audit, 'Live and matches your key.');
    } else if (pub.kind === 'warn' && pub.summary.startsWith('Optional .pub key file not available:')) {
      addRow('warn', audit, 'Not uploaded yet (optional \u2014 verification works without it).');
    } else if (pub.kind === 'warn') {
      addRow(pubConflict ? 'fail' : 'warn', audit, pub.summary);
    } else {
      addRow('warn', audit, 'Optional.');
    }

    if (record) {
      const finding = publicRecordFinding(record);
      const row = addRow(record.onRecordSince != null ? 'ok' : record.conflict != null ? 'fail' : 'warn',
        'Public record', [finding.summary, ...finding.details].join(' '));
      appendPermaLinks(row, record.witnesses);
    } else if (matchesOurKey && dns.diag.state === 'insecure') {
      addRow('warn', 'Public record', 'Witness check skipped. Enable it to confirm a matching capture.');
    }
    if (pubConflict) {
      w4VerifyResult.replaceChildren(makeCard('invalid', 'Conflicting public key file',
        'The optional .pub file is inconsistent. Check the existing record before publishing; do not overwrite another key or selector.', list));
    } else if (!v.retired && v.kind !== 'invalid' && !matchesOurKey) {
      w4VerifyResult.replaceChildren(makeCard('invalid', 'Different key is live',
        'Do not overwrite this selector. Check your key or choose a new selector in Step 1.', list));
    } else {
      w4VerifyResult.replaceChildren(makeCard(v.kind, v.badge, v.summary, list));
    }
    w4Done.hidden = v.kind !== 'verified' || !matchesOurKey || !!pubConflict;
  }

  function resetWizard() {
    state = null;
    pendingPemBytes = null;
    w1Ready.hidden = true;
    w1Status.replaceChildren();
    w3Result.replaceChildren();
    w4VerifyResult.replaceChildren();
    w4Done.hidden = true;
    existingPemInput.value = '';
    existingPubInput.value = '';
    existingPassInput.value = '';
    existingPassWrap.hidden = true;
    currentStep = 1;
    updateStepper();
    domainInput.focus();
  }

  el('w4-back').addEventListener('click', () => goToStep(3));
  el('w4-start-over').addEventListener('click', resetWizard);
  el('w4-restart').addEventListener('click', resetWizard);

  for (const s of [1, 2, 3, 4] as Step[]) {
    stepBtns[s].addEventListener('click', () => {
      if (s === 1 || state) goToStep(s);
    });
  }

  updateStepper();
}

if (typeof document !== 'undefined' && document.getElementById('w1-form')) wireSetupWizard();
