import {
  AFRelationship, drawSvgPath, PDFDocument, type PDFFont, PDFOperator, PDFOperatorNames,
  type PDFPage, rgb, StandardFonts,
} from 'pdf-lib';
import logo from '../public/brand/sdpp-logo-horizontal.svg?raw';
import { algorithmLabel, base64, digest } from './core';
import type { Receipt, RenderPdf } from './receipt';

const ink = rgb(.1, .12, .12), grey = rgb(.29, .33, .33), rule = rgb(.77, .79, .78);
const red = rgb(.74, .16, .12), green = rgb(.08, .36, .26), amber = rgb(.52, .32, .04);
const paper = rgb(.96, .96, .94);
const width = 595, height = 842, left = 43, right = width - left, column = right - left;
const utc = (seconds: number) => new Date(seconds * 1000).toISOString().replace('.000Z', 'Z');
const names = { ia: 'Internet Archive', arquivo: 'Arquivo.pt', perma: 'Perma.cc' };
const counted = (n: number, what: string) => `${n.toLocaleString('en-US')} ${what}${n === 1 ? '' : 's'}`;
const dateLabel = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
});

function interpretation(receipt: Receipt) {
  const row = receipt.records[0];
  if (receipt.expectedDomainPresent === false && receipt.records.some(r => r.domain)) return {
    title: 'The expected domain is missing',
    detail: 'None of the records names the expected domain. Do not rely on a signature from another domain.', color: red,
  };
  if (receipt.records.length > 1) {
    const count = receipt.records.filter(r => r.status.startsWith('Verified')).length;
    return {
      title: `${count} of ${receipt.records.length} signatures verified`,
      detail: 'Each signature is a separate claim. Check the domain and evidence for each one in the following pages.',
      color: count === receipt.records.length ? green
        : !count && receipt.records.some(r => r.status === 'Invalid' || r.status === 'Revoked') ? red : amber,
    };
  }
  if (row.status.startsWith('Verified')) {
    if (row.role === 'witness') return {
      title: 'The witness signature checks out',
      detail: 'This result concerns the witness signature only. It does not establish the publisher’s current authorization or the time of retrieval.', color: green,
    };
    return {
      title: 'The signed content matches',
      detail: 'The signature matches the signed bytes and the key authorized by the domain. Check that this is the domain you expected.', color: green,
    };
  }
  if (row.status === 'Unsigned') return {
    title: 'No signature was found', detail: 'The file alone could not establish its signing domain. If you received a separate .sdpp file, select it alongside the original and check again.', color: amber,
  };
  if (row.status === 'Revoked') return {
    title: 'The key was revoked', detail: 'Do not rely on this signature. An earlier timestamp or archive copy cannot override a revocation.', color: red,
  };
  if (row.status === 'Invalid') return {
    title: 'The signature did not pass', detail: 'The check failed. Obtain an unchanged copy of the file and its matching signature before relying on it.', color: red,
  };
  return {
    title: receipt.policy.mode === 'offline-archive' ? 'Only saved evidence was checked' : 'Verification is inconclusive',
    detail: 'Current authorization could not be established. Missing evidence is not proof that the file changed.', color: amber,
  };
}

function witnessSummary(r: Receipt['records'][number], policy: Receipt['policy']) {
  if (r.conflict != null) return `Conflicting capture at ${utc(r.conflict)}.`;
  if (r.onRecordSince != null) return `Matching public record since ${utc(r.onRecordSince)}.`;
  if (r.archiveLookup === 'unavailable') return 'Archive lookup unavailable. This is not evidence that no copy exists.';
  if (r.archiveLookup === 'partial') return 'Only partial evidence was available. Too few matching captures to meet the policy.';
  if (r.witnesses?.length) return 'Checked, but not enough matching captures to meet the policy.';
  if (policy.mode === 'offline-archive') return 'Not checked. Offline mode uses only saved evidence.';
  if (!policy.witnesses) return 'Not checked. Archive lookups were disabled.';
  return r.path === 'dnssec' ? 'Not checked. DNSSEC did not require a witness lookup.' : 'No archive lookup was made.';
}

export const renderReceipt: RenderPdf = async (receipt, json) => {
  const doc = await PDFDocument.create();
  const checked = new Date(receipt.completedAt);
  doc.setTitle('SDPP verification receipt');
  doc.setLanguage('en');
  doc.setCreator('SDPP web verifier — local report');
  doc.setCreationDate(checked);
  doc.setModificationDate(checked);
  await doc.attach(json, 'sdpp-receipt.json', {
    mimeType: 'application/json', description: 'The complete unsigned verification receipt',
    creationDate: checked, afRelationship: AFRelationship.Data,
  });
  const receiptHash = base64(await digest(json));
  const [serif, regular, bold, mono] = await Promise.all([
    StandardFonts.TimesRomanBold, StandardFonts.Helvetica, StandardFonts.HelveticaBold, StandardFonts.Courier,
  ].map(name => doc.embedFont(name)));
  const printable = new Set(regular.getCharacterSet());
  // Preserve unsupported characters visibly rather than letting controls change the reading order.
  function safe(value: string) {
    return Array.from(value, c => {
      const code = c.codePointAt(0)!;
      return code >= 32 && printable.has(code) ? c : `[U+${code.toString(16).toUpperCase().padStart(4, '0')}]`;
    }).join('');
  }
  const brand = new DOMParser().parseFromString(logo, 'image/svg+xml');
  const paths = [...brand.querySelectorAll('path')];
  let page: PDFPage, y = 0;
  const text = (value: string, x: number, top: number, font: PDFFont, size: number, color = ink) =>
    page.drawText(value, { x, y: height - top - size, font, size, color });
  const line = (top: number, color = rule, thickness = .6) =>
    page.drawLine({ start: { x: left, y: height - top }, end: { x: right, y: height - top }, color, thickness });
  function newPage() {
    page = doc.addPage([width, height]);
    for (const path of paths) {
      const ops = drawSvgPath(path.getAttribute('d')!, {
        x: left, y: height - 27, scale: .125, color: ink, borderColor: undefined, borderWidth: 0,
      });
      // The ibex mark cuts out its inner ring using the SVG even-odd fill rule.
      page.pushOperators(...ops.map(op => path.getAttribute('fill-rule') === 'evenodd' && op.toString() === 'f'
        ? PDFOperator.of(PDFOperatorNames.FillEvenOdd) : op));
    }
    text('VERIFICATION RECEIPT', right - 126, 30, bold, 10);
    text('LOCAL REPORT   /   UNSIGNED', right - 126, 46, regular, 8, grey);
    line(73, ink, 1);
    page.drawRectangle({ x: left, y: height - 75, width: 64, height: 4, color: red });
    y = 91;
  }
  function ensure(space: number) {
    if (y + space > 766) newPage();
  }
  function wrap(value: string, font: PDFFont, size: number, available: number) {
    const lines: string[] = [];
    let current = '';
    for (const token of safe(value).split(/ +/)) {
      const next = current ? current + ' ' + token : token;
      if (font.widthOfTextAtSize(next, size) <= available) { current = next; continue; }
      if (current) lines.push(current);
      current = '';
      for (const c of token) {
        if (font.widthOfTextAtSize(current + c, size) > available) { lines.push(current); current = ''; }
        current += c;
      }
    }
    if (current) lines.push(current);
    return lines;
  }
  function paragraph(value: string, font = regular, size = 11, color = ink) {
    for (const part of wrap(value, font, size, column)) {
      ensure(size * 1.4);
      text(part, left, y, font, size, color);
      y += size * 1.4;
    }
    y += 7;
  }
  function heading(title: string) {
    ensure(70);
    y += 9;
    text(title, left, y, serif, 19);
    y += 30;
    line(y, ink);
  }
  function row(label: string, value: string, code = false) {
    const font = code ? mono : regular, size = code ? 9.3 : 10.5;
    const visible = value.length > 2048 ? value.slice(0, 2048) + '… [continued in JSON]' : value;
    const pieces = wrap(visible, font, size, column - 134);
    ensure(Math.min(13 * pieces.length + 11, 120));
    y += 5;
    text(label, left, y, bold, 9.5, grey);
    for (const part of pieces) {
      ensure(14);
      text(part, left + 134, y, font, size);
      y += 13;
    }
    y += 5;
    line(y);
  }
  const { file, records, policy, dns } = receipt;
  const first = records[0];
  const single = records.length === 1;
  const story = interpretation(receipt);
  newPage();
  text('Generated in your browser. Not signed or issued by sdpp.net.', left, y, bold, 9.5, grey);
  y += 34;
  const headingStatus = receipt.expectedDomainPresent === false && records.some(r => r.domain)
    ? 'EXPECTED DOMAIN NOT VERIFIED' : receipt.verdict.toUpperCase();
  text(headingStatus, left, y, bold, 11, story.color);
  y += 17;
  paragraph(story.title, serif, 31);
  paragraph(story.detail, regular, 13, grey);
  if (single && first.status.startsWith('Verified')) {
    const dates = [{ label: 'File checked', ms: checked.getTime() }];
    if (first.timeEvidence?.trustedTime != null) dates.push({ label: 'Trusted timestamp', ms: first.timeEvidence.trustedTime * 1000 });
    if (first.onRecordSince != null) dates.push({ label: 'Oldest matching capture', ms: first.onRecordSince * 1000 });
    if (dates.length > 1) {
      y += 13;
      line(y, grey);
      dates.sort((a, b) => a.ms - b.ms).forEach(({ label, ms }, i) => {
        const x = left + i * (column / dates.length);
        page.drawRectangle({ x, y: height - y - 2.5, width: 5, height: 5, color: red });
        text(label, x, y + 10, bold, 9, grey);
        text(`${dateLabel.format(ms)} UTC`, x, y + 25, regular, 10.5);
      });
      y += 46;
    }
  }
  heading('The check at a glance');
  row('File', `${file.name ?? 'Name withheld'}  /  ${counted(file.size, 'byte')}`);
  if (file.name && safe(file.name) !== file.name) row('File name', 'Special characters are shown as Unicode codes. See JSON for the exact name.');
  row('Checked at', `${dateLabel.format(checked)} UTC (device clock)`);
  if (policy.expectedDomain) row('Expected domain', `${policy.expectedDomain} — ${receipt.expectedDomainVerified ? 'verified' : 'not verified'}`);
  if (single) {
    if (first.domain) row(first.status.startsWith('Verified') ? 'Signing domain' : 'Claimed domain', first.domain);
    row('Finding', `${first.status} — ${first.reason}`);
    if (first.archiveEvidence?.status === 'verified') {
      row('Saved proof', 'The attached DNSSEC chain and joint timestamp passed. This is historical evidence, not a current revocation check.');
    } else if (first.path === 'dnssec' && policy.mode === 'online') {
      row('DNSSEC', 'Confirmed by a trusted resolver. No independently validated chain was saved.');
    }
    const stamp = first.timeEvidence;
    row('Independent time', stamp?.trustedTime != null
      ? `Signature existed by ${utc(stamp.trustedTime)}, subject to timestamp accuracy. This is not a file creation date.`
      : `No trusted timestamp established (${stamp?.status ?? 'not evaluated'}).`);
    row('Public witnesses', witnessSummary(first, policy));
    if (first.recent) row('Recent evidence', `The oldest matching copy is less than ${(first.threshold ?? 2592000) / 86400} days old. Confirm that you expected a new key.`);
  } else {
    for (const [index, r] of records.entries()) {
      const role = r.role === 'witness' ? ' (witness only)' : '';
      row(`Record ${index + 1}`, `${r.domain ?? 'Unidentified'}${role} — ${r.status}`);
    }
  }
  row('Scope', file.scope);
  row('File SHA-512', file.sha512, true);
  ensure(110);
  y += 23;
  page!.drawRectangle({ x: left, y: height - y - 82, width: column, height: 82, color: paper });
  text('How to read this receipt', left + 14, y + 10, serif, 15);
  const note = 'Anyone can edit this receipt. Recheck the original file and any detached signature to confirm current authorization. A signature does not establish authorship, accuracy or safety. The PDF contains the complete JSON receipt as an attachment.';
  wrap(note, regular, 10.2, column - 28).forEach((part, i) => text(part, left + 14, y + 33 + 13 * i, regular, 10.2, grey));

  newPage();
  paragraph('The evidence', serif, 26);
  paragraph('Times are in UTC. Digests use Base64. The attached JSON retains the available signature data, DNS responses and archive records.', regular, 11, grey);
  row('Verification mode', policy.mode === 'offline-archive' ? 'Offline archive only. Live revocation was not checked.'
    : policy.mode === 'local' ? 'Live DNS, with DNSSEC validation on this device.' : 'Live DNS, relying on the selected resolver for DNSSEC.');
  row('Checked at', `${receipt.completedAt} (device clock)`);
  row('Key lookups', `${counted(dns.keyLookups, 'DNS key lookup')}; ${counted(receipt.https.lookups, 'direct publisher check')}.`);
  row('Timestamp policy', policy.timestamps === 'off' ? 'Timestamp checking was off.'
    : `${policy.timestamps === 'custom' ? 'User-supplied roots' : 'Built-in public roots'}; ${policy.minArchiveTsas === 1 ? 'one time authority required' : 'two time authorities required'} for archival evidence.`);
  if (file.checkedSha512 && file.checkedSha512 !== file.sha512) row('Signed bytes SHA-512', file.checkedSha512, true);
  for (const [index, r] of records.entries()) {
    heading(`Record ${index + 1} of ${records.length}`);
    row('Result', `${r.status} — ${r.reason}`);
    if (r.role === 'witness') row('Witness only', 'The publisher’s current authorization is a separate check.');
    if (r.domain) row('Domain / selector', `${r.domain} / ${r.selector ?? 'unknown'}`);
    if (r.algorithm) row('Algorithm', algorithmLabel(r.algorithm));
    if (r.source) row('Declared source', r.source, true);
    if (r.time != null) row('Claimed signing time', `${utc(r.time)} (self-reported)`);
    if (r.keyNotAfter != null) row('Retirement cutoff', utc(r.keyNotAfter));
    if (r.declaredSha512 && r.declaredSha512 !== file.checkedSha512) row('Declared SHA-512', r.declaredSha512, true);
    if (r.keyFingerprint) row('Key fingerprint', r.keyFingerprint, true);
    if (r.recordUrl) row('Expected record URL', r.recordUrl, true);
    const archive = r.archiveEvidence;
    if (archive && archive.status !== 'absent') {
      row('Archived DNSSEC', `${archive.status} — ${archive.reason}`);
      if (archive.existedByMs != null) row('Existed together by', new Date(archive.existedByMs).toISOString());
      if (archive.rootAnchorId) row('DNS root anchor', `${archive.rootAnchorId}; ${archive.chainDepth} zone cuts; ${archive.cnameHops} aliases.`);
      for (const warning of archive.warnings) row('DNSSEC warning', warning);
    }
    const stamp = r.timeEvidence;
    if (stamp) {
      row('Timestamp', `${stamp.status}; ${counted(stamp.tokens, 'token')}. ${stamp.imprint === 'joint' ? 'Binds signature and DNSSEC evidence.' : stamp.imprint === 'bare' ? 'Binds signature only.' : ''}`);
      if (stamp.trustedTime != null) row('Time accuracy', stamp.accuracyMs == null ? 'Not stated by the authority' : `±${stamp.accuracyMs} ms`);
      for (const proof of stamp.proofs) {
        row(proof.renewal ? 'Renewal' : 'Time authority', `${proof.authority} at ${utc(proof.time)}. ${proof.trustVersion ? 'Public roots ' + proof.trustVersion : 'Custom roots'}.`);
        row('Anchor SHA-256', proof.anchorSha256, true);
      }
      if (stamp.renewBefore != null) row('Renew before', utc(stamp.renewBefore));
      for (const warning of stamp.warnings) row('Time warning', warning);
    }
    if (r.registration) for (const signal of r.registration) row(signal.label, `${signal.rows.join(' ')} (informational only)`);
    if (r.recent && !single) row('Recent evidence', 'The oldest matching capture is within the new-key warning period.');
    if (r.witnesses?.length) {
      heading('The public record');
      row('Archive policy', `${witnessSummary(r, policy)} Minimum: ${r.minWitnesses}. Relay-supplied dates and copies are not independent proof.`);
      for (const w of r.witnesses) {
        row(names[w.id], `${counted(w.observations.length, 'usable capture')}. ${w.note}`);
        for (const o of w.observations) {
          const copy = receipt.archives.captures.find(c => c.provider === w.id && c.replayUrl === o.url && c.capturedAt === o.at);
          row(o.match ? 'Matched' : copy?.revoked ? 'Revocation observed' : 'Conflicted', utc(o.at));
          row('Capture URL', o.url, true);
        }
        for (const link of w.links) if (!w.observations.some(o => o.url === link)) row('Unverified link', link, true);
      }
    }
  }
  if (dns.replies.length) {
    const lines = new Set<string>();
    heading('DNS responses');
    for (const reply of dns.replies) {
      const state = reply.answer?.state;
      const finding = state === 'insecure' ? 'unsigned delegation' : state === 'secure'
        ? policy.mode === 'local' ? 'validated locally' : 'resolver reports DNSSEC'
        : reply.failure === 'rejected' ? 'answer rejected' : state ?? 'transport unavailable';
      row(reply.resolver, `${reply.owner} — ${finding}. ${reply.error ?? reply.answer?.problem ?? ''}`);
      for (const txt of reply.answer?.txt ?? []) {
        if (txt.startsWith('v=SDPP1;')) lines.add(txt);
      }
    }
    for (const txt of [...lines].slice(0, 16)) row('Observed DNS TXT', txt, true);
    if (lines.size > 16) row('Additional records', 'See the JSON attachment for all responses.');
    row('Saved DNS evidence', `${counted(dns.packets.length, 'response packet')}; ${counted(dns.validatedChains.length, 'locally validated chain')}. A resolver’s assertion alone is not a saved chain.`);
    if (dns.validatedChains.length) {
      for (const packet of dns.packets) row(packet.type, `${packet.name}  /  ${packet.resolver}  /  ${packet.at}`);
      for (const anchor of dns.configuredRootAnchors) {
        if (records.some(r => r.archiveEvidence?.rootAnchorId === anchor.id)) row(`Archive root ${anchor.id}`, anchor.digest, true);
      }
    }
  }
  for (const request of receipt.https.confirmations) row('Publisher HTTPS', `${request.requestedUrl} — ${request.error ?? 'Response saved in JSON'}`);
  for (const warning of receipt.omissions) row('Not included', warning);
  for (const [index, sheet] of doc.getPages().entries()) {
    page = sheet;
    text('JSON SHA-512', left, 777, bold, 8, grey);
    text(receiptHash, left + 72, 777, mono, 8, grey);
    line(794, ink);
    text(`SDPP WEB ${receipt.verifier.version}   /   RECEIPT V${receipt.version}   /   ${receipt.completedAt.slice(0, 10)}   /   UNSIGNED`, left, 805, bold, 8, grey);
    text(`${index + 1}   /   ${doc.getPageCount()}`, right - 44, 804, bold, 9, grey);
  }
  return doc.save();
};
