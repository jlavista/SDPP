import { base64, FormatError, keyPrefix, owner } from './core';
import { wireCopyButton } from './clipboard';
import { el, element } from './dom';
import { classifyDnsRecord, diagnoseDns } from './doh';
import { action, provider } from './verifier-ui';

type Mode = 'rotate-keep' | 'rotate-retire' | 'revoke';

function renderCodeBox(title: string, content: string): HTMLElement {
  const box = document.createElement('div');
  box.className = 'code-box';
  const head = document.createElement('div');
  head.className = 'code-head';
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'copy-btn';
  btn.textContent = 'Copy';
  const pre = document.createElement('pre');
  pre.textContent = content;
  wireCopyButton(btn, () => content, pre);
  head.append(element('strong', title), btn);
  box.append(head, pre);
  return box;
}

export function wireRotationHelper() {
  const domainInput = el<HTMLInputElement>('domain');
  const oldSelInput = el<HTMLInputElement>('old-selector');
  const newSelInput = el<HTMLInputElement>('new-selector');
  const newSelWrap = el('new-selector-wrap');
  const modeInputs = [...document.querySelectorAll<HTMLInputElement>('input[name="mode"]')];
  const planOut = el('plan-output');
  const liveOut = el('live-status');

  const params = new URLSearchParams(window.location.search);
  if (params.get('domain')) domainInput.value = params.get('domain')!;
  if (params.get('selector')) oldSelInput.value = params.get('selector')!;

  function activeMode(): Mode {
    return (modeInputs.find(m => m.checked)?.value as Mode | undefined) ?? 'rotate-keep';
  }

  function renderPlan() {
    const mode = activeMode();
    newSelWrap.hidden = mode === 'revoke';
    const domain = domainInput.value.trim().replace(/\.+$/, '').toLowerCase();
    const oldSel = oldSelInput.value.trim().toLowerCase();
    const newSel = newSelInput.value.trim().toLowerCase();

    planOut.replaceChildren();
    let oldOwner = '';
    try {
      oldOwner = owner(domain, oldSel);
    } catch (error) {
      planOut.append(element('p', error instanceof FormatError ? error.message : 'Enter a valid domain and current selector.'));
      return;
    }

    let newOwner = '';
    if (mode !== 'revoke') {
      try {
        newOwner = owner(domain, newSel);
      } catch (error) {
        planOut.append(element('p', error instanceof FormatError ? error.message : 'Enter a valid new selector.'));
        return;
      }
      if (oldSel === newSel) {
        const warn = element('strong', 'Selector collision: pick a new selector name');
        warn.dataset.kind = 'invalid';
        planOut.append(warn, element('p', `Overwriting "${oldSel}" with a new key would immediately invalidate every existing file signed with "${oldSel}". Use a distinct selector such as "${oldSel === 'demo1' ? 'demo2' : oldSel + '-next'}".`));
        return;
      }
    }

    const list = document.createElement('ol');
    list.className = 'plan-list';

    if (mode === 'rotate-keep' || mode === 'rotate-retire') {
      const heading = element('strong', mode === 'rotate-keep'
        ? `Planned rotation: "${oldSel}" \u2192 "${newSel}" (keep old files verifiable)`
        : `Planned rotation & retirement: "${oldSel}" \u2192 "${newSel}"`);
      heading.dataset.kind = 'verified';
      planOut.append(heading);

      const s1 = document.createElement('li');
      s1.append('Generate a new Ed25519 key pair under selector ', element('code', newSel), ' (never overwrite ', element('code', oldOwner), ').');
      const s2 = document.createElement('li');
      s2.append('Publish ', element('code', newOwner), ' in DNS TXT and, if your domain does not use DNSSEC, serve the bare Base64 key at ', element('code', `https://${domain}/.well-known/sdpp/${newSel}.txt`), '.');
      const s3 = document.createElement('li');
      s3.append('Wait for DNS TTL propagation, then verify ', element('code', newSel), ' is ready before signing with it.');
      const s4 = document.createElement('li');
      s4.append('Switch your signing tool (', element('code', `--selector ${newSel}`), ') to the new key.');
      const s5 = document.createElement('li');
      if (mode === 'rotate-keep') {
        s5.append('Keep ', element('code', oldOwner), ' (and ', element('code', `/.well-known/sdpp/${oldSel}.txt`), ' if unsigned) online for as long as older files should verify.');
      } else {
        s5.append('After new signatures replace old ones, delete ', element('code', oldOwner), ' and ', element('code', `/.well-known/sdpp/${oldSel}.txt`), '. Existing old files will report ', element('strong', 'Unable to verify'), ' (not Revoked).');
      }
      list.append(s1, s2, s3, s4, s5);
      planOut.append(list);

      const strip = document.createElement('div');
      strip.className = 'tool-strip';
      const signLink = element('a', `Generate ${newSel} key & config`) as HTMLAnchorElement;
      signLink.href = `./sign.html?domain=${encodeURIComponent(domain)}&selector=${encodeURIComponent(newSel)}`;
      const checkLink = element('a', `Verify ${newSel} live`) as HTMLAnchorElement;
      checkLink.href = `./check-domain.html?domain=${encodeURIComponent(domain)}&selector=${encodeURIComponent(newSel)}`;
      strip.append(signLink, checkLink);
      planOut.append(strip);
    } else {
      const heading = element('strong', `Emergency revocation: permanently revoke "${oldSel}"`);
      heading.dataset.kind = 'invalid';
      planOut.append(heading, element('p', 'Deleting a DNS record yields "Unable to verify". To mark every file ever signed with this key as Revoked (even timestamped files), leave the TXT record in place with an empty p= value:'));

      const s1 = document.createElement('li');
      s1.append('Replace the DNS TXT value at ', element('code', oldOwner), ' with the exact revocation string below (empty ', element('code', 'p='), ').');
      const s2 = document.createElement('li');
      s2.append('Remove ', element('code', `https://${domain}/.well-known/sdpp/${oldSel}.txt`), ' so the compromised key is no longer served over HTTPS.');
      const s3 = document.createElement('li');
      s3.append('Never delete ', element('code', oldOwner), ' and never reuse selector ', element('code', oldSel), ' for another key.');
      const s4 = document.createElement('li');
      s4.append('Publish your replacement key under a fresh selector (e.g. ', element('code', `${oldSel}-r1`), ') and verify the revocation record live.');
      list.append(s1, s2, s3, s4);
      planOut.append(list);
      planOut.append(renderCodeBox(`Revocation DNS TXT value for ${oldOwner}`, keyPrefix));

      const strip = document.createElement('div');
      strip.className = 'tool-strip';
      const checkLink = element('a', `Verify ${oldSel} shows Revoked`) as HTMLAnchorElement;
      checkLink.href = `./check-domain.html?domain=${encodeURIComponent(domain)}&selector=${encodeURIComponent(oldSel)}`;
      strip.append(checkLink);
      planOut.append(strip);
    }
  }

  async function inspectOne(ownerName: string, label: string): Promise<HTMLElement> {
    const sec = document.createElement('section');
    const { diag, dnsKey, dnsError, revoked, observedEmpty } = classifyDnsRecord(await diagnoseDns(ownerName, provider()));
    const auth = diag.state === 'secure' ? 'DNSSEC active' : diag.state === 'insecure' ? 'Unsigned DNS' : 'DNSSEC indeterminate';
    if (diag.state === 'indeterminate') {
      const s = element('strong', `${label} (${ownerName}): DNSSEC indeterminate`);
      s.dataset.kind = 'warn';
      const detail = observedEmpty
        ? 'An empty p= record was observed, but verifiers cannot treat it as Revoked while DNSSEC status is indeterminate.'
        : 'Could not establish whether this zone is DNSSEC-authenticated or cleanly unsigned; verifiers stop here.';
      sec.append(s, element('p', `${auth}. ${detail}`));
      return sec;
    }
    if (diag.aliasError) {
      const s = element('strong', `${label} (${ownerName}): Alias / DNS error`);
      s.dataset.kind = 'invalid';
      sec.append(s, element('p', diag.aliasError));
      return sec;
    }
    if (diag.rcode === 'NXDOMAIN') {
      const s = element('strong', `${label} (${ownerName}): Not published (NXDOMAIN)`);
      s.dataset.kind = 'other';
      sec.append(s, element('p', `${auth}. No TXT record exists at this selector.`));
      return sec;
    }
    if (revoked) {
      const s = element('strong', `${label} (${ownerName}): Revoked (empty p=)`);
      s.dataset.kind = 'invalid';
      sec.append(s, element('p', `${auth}. This selector is permanently revoked.`));
      return sec;
    }
    if (dnsKey) {
      const s = element('strong', `${label} (${ownerName}): Active key published`);
      s.dataset.kind = 'verified';
      sec.append(s, element('p', `${auth}. Key fingerprint: ${base64(dnsKey).slice(0, 16)}...`));
      return sec;
    }
    const s = element('strong', `${label} (${ownerName}): ${dnsError ?? 'Unexpected TXT state'}`);
    s.dataset.kind = 'warn';
    sec.append(s, element('p', `${auth}.`));
    return sec;
  }

  for (const input of [domainInput, oldSelInput, newSelInput, ...modeInputs]) {
    input.addEventListener('input', () => {
      liveOut.replaceChildren();
      renderPlan();
    });
    input.addEventListener('change', () => {
      liveOut.replaceChildren();
      renderPlan();
    });
  }

  el('check-live-selectors').addEventListener('click', () => void action(liveOut, async () => {
    const domain = domainInput.value.trim().replace(/\.+$/, '').toLowerCase();
    const oldSel = oldSelInput.value.trim().toLowerCase();
    const newSel = newSelInput.value.trim().toLowerCase();
    const oldOwner = owner(domain, oldSel);
    if (/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(domain)) {
      throw new Error('Live selector check requires a public DNS domain name');
    }
    const items: HTMLElement[] = [await inspectOne(oldOwner, 'Current selector')];
    if (activeMode() !== 'revoke' && newSel) {
      const newOwner = owner(domain, newSel);
      if (newOwner !== oldOwner) items.push(await inspectOne(newOwner, 'New selector'));
    }
    liveOut.replaceChildren(...items);
  }));

  renderPlan();
}

wireRotationHelper();
