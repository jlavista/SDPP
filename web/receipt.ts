import { version } from '../package.json';
import { base64, digest, httpsKeyUrl, splitLines, TransportUnavailable, utf8, type Answer, type Confirm, type Report, type Resolver, type VerifyOptions } from './core';
import { DEFAULT_ROOT_ANCHORS } from './dnssec-archive';
import { endpoints, liveResolver, singleResolver, type Provider } from './doh';
import { element } from './dom';
import { publisherLine } from './network';
import { signedRecords, type Signal } from './registration-ui';
import { summarize } from './results';
import { WITNESS_VERSION, type WitnessOptions } from './witness';
import { browserWitnesses } from './witness-relay';
import type { TsaSource } from './verifier-ui';

interface Policy {
  mode: 'online' | 'local' | 'offline-archive';
  resolver: Provider;
  expectedDomain?: string;
  timestamps: TsaSource;
  minArchiveTsas: number;
  witnesses: boolean;
  contactPublisher: boolean;
  confirmDomain?: string;
}

interface DnsReply {
  owner: string;
  resolver: Provider;
  at: string;
  answer?: Answer;
  error?: string;
  failure?: 'transport' | 'rejected';
}

interface Exchange {
  owner: string;
  resolver: Provider;
  name: string;
  type: string;
  at: string;
  wireBase64: string;
}

interface Capture {
  originalUrl: string;
  replayUrl: string;
  provider: string;
  checkedAt: string;
  capturedAt: number;
  record: string;
  revoked: boolean;
}

interface ArchiveCheck {
  originalUrl: string;
  provider: string;
  selector: string;
  ph: string;
  at: string;
  availability: 'checked' | 'partial' | 'unavailable';
}

function archiveState(checks: ArchiveCheck[]) {
  if (!checks.length) return 'not checked';
  if (checks.every(c => c.availability === 'unavailable')) return 'unavailable';
  return checks.every(c => c.availability === 'checked') ? 'checked' : 'partial';
}

interface Input {
  bytes: Uint8Array;
  content?: Uint8Array;
  payload?: Uint8Array;
  scope: string;
  signals?: readonly (readonly Signal[])[];
}

const now = () => new Date().toISOString();
const message = (error: unknown) => error instanceof Error ? error.message : String(error);
const hash = async (bytes: Uint8Array) => base64(await digest(bytes));

// Collect only the responses used by this run. Export never performs a new lookup.
export class ReceiptRun {
  private readonly startedAt = now();
  private readonly replies: DnsReply[] = [];
  private readonly packets: Exchange[] = [];
  private readonly chains: { owner: string; resolver: Provider; wireBase64: string }[] = [];
  private readonly captures: Capture[] = [];
  private readonly checks: ArchiveCheck[] = [];
  private readonly confirmations: { requestedUrl: string; at: string; bodyBase64?: string; error?: string }[] = [];
  private readonly omissions = new Set<string>();

  constructor(private readonly policy: Policy) {}

  options(): VerifyOptions {
    const { mode, resolver, contactPublisher, confirmDomain, minArchiveTsas, witnesses } = this.policy;
    if (mode === 'offline-archive') return { offlineArchiveOnly: true, minArchiveTsas };
    const clients = new Map<Provider, Resolver>();
    let wireBytes = 0;
    const resolve = liveResolver(resolver, mode === 'local', async (owner, id) => {
      let client = clients.get(id);
      if (!client) {
        client = singleResolver(id, mode === 'local', {
          packet: (owner, name, type, bytes) => {
            wireBytes += bytes.length;
            if (wireBytes > 1024 * 1024 || this.packets.length >= 256) {
              this.omissions.add('Additional DNS packets omitted after 1 MiB or 256 packets.');
              return;
            }
            this.packets.push({ owner, resolver: id, name, type, at: now(), wireBase64: base64(bytes) });
          },
          chain: (owner, bytes) => this.chains.push({ owner, resolver: id, wireBase64: base64(bytes) }),
        });
        clients.set(id, client);
      }
      try {
        const answer = await client(owner);
        this.replies.push({ owner, resolver: id, at: now(), answer });
        return answer;
      } catch (error) {
        this.replies.push({ owner, resolver: id, at: now(), error: message(error),
          failure: error instanceof TransportUnavailable ? 'transport' : 'rejected' });
        throw error;
      }
    });
    return { resolve, minArchiveTsas, confirmDomain, confirm: contactPublisher ? this.confirm : undefined,
      witness: witnesses ? this.witnessOptions() : false };
  }

  private readonly confirm: Confirm = async (domain, selector, ph) => {
    const requestedUrl = httpsKeyUrl(domain, selector, ph);
    try {
      const body = await publisherLine(domain, selector, ph);
      this.confirmations.push({ requestedUrl, at: now(), bodyBase64: base64(body) });
      return body;
    } catch (error) {
      this.confirmations.push({ requestedUrl, at: now(), error: message(error) });
      throw error;
    }
  };

  private witnessOptions(): WitnessOptions {
    const { relay } = browserWitnesses();
    const seen = new Set<string>();
    return { relay: async (domain, selector, ph, at) => {
      const result = await relay(domain, selector, ph, at);
      const originalUrl = httpsKeyUrl(domain, selector, ph);
      const identity = `${originalUrl}:${selector}:${ph}`;
      if (!seen.has(identity)) {
        seen.add(identity);
        for (const [provider, source] of Object.entries(result)) {
          this.checks.push({ originalUrl, provider, selector, ph, at: now(), availability: source.availability });
          for (const { at, record, url } of source.rows) {
            // The v2 relay parser validates exactly one LF and exposes the line without it.
            this.captures.push({ originalUrl, provider, replayUrl: url, checkedAt: now(), capturedAt: at,
              record: record.line + '\n', revoked: record.revoked });
          }
        }
      }
      return result;
    } };
  }

  async snapshot(report: Report, input: Input) {
    const completedAt = now();
    const summary = summarize(report, this.policy.expectedDomain);
    const { bytes, content, payload, scope, signals } = input;
    const parsed = signedRecords(payload, report.records.length);
    const fileHash = await hash(bytes);
    const incomplete = !!payload && parsed.some(r => !r);
    const lines = incomplete && parsed.some(Boolean) ? splitLines(payload) : [];
    if (incomplete) this.omissions.add('Full signature block omitted. Only individually parsed lines are included.');
    const records = report.records.map((row, i) => {
      const record = parsed[i];
      const recordUrl = row.domain && row.selector && row.keyFingerprint
        ? httpsKeyUrl(row.domain, row.selector, row.keyFingerprint) : null;
      return {
        ...row, recordUrl, role: row.domain === 'sdpp.net' && row.selector === 'witness1' ? 'witness' : 'signer',
        archiveLookup: archiveState(this.checks.filter(c => c.originalUrl === recordUrl && c.selector === row.selector && c.ph === row.keyFingerprint)),
        ...(record && incomplete ? { signatureLine: lines[i] } : {}),
        declaredSha512: record ? base64(record.digest) : null, source: record?.source ?? null,
        archivedDnssecBase64: record?.dns ?? null, timestampTokensBase64: record?.tokens ?? [],
        registration: signals?.[i],
      };
    });
    const verdict = records.length === 1 ? records[0].status
      : summary.allRecordsVerified ? 'All signatures verified'
      : summary.mixedResults ? 'Mixed results' : records[0].status;
    return {
      format: 'sdpp-verification-receipt', version: 1, signed: false,
      notice: 'Generated locally in the reader’s browser. Not signed or issued by sdpp.net. Recheck the original file.',
      verifier: { name: 'SDPP web verifier', version }, startedAt: this.startedAt, completedAt,
      timeBasis: 'Browser clock, UTC. Numeric times are Unix seconds unless marked as milliseconds.',
      verdict, expectedDomainPresent: summary.expectedDomainPresent, expectedDomainVerified: summary.expectedDomainVerified,
      file: { name: null as string | null, size: bytes.length, sha512: fileHash, binding: report.binding, scope,
        checkedSha512: content ? (content === bytes ? fileHash : await hash(content)) : null },
      policy: { ...this.policy, witnessPolicy: WITNESS_VERSION },
      records,
      signaturePayload: payload ? { size: payload.length, sha512: await hash(payload),
        base64: parsed.every(Boolean) ? base64(payload) : null,
        note: 'Original signature block or detached sidecar. Trailing evidence is evaluated separately.' } : null,
      dns: { keyLookups: report.keyLookups, replies: this.replies, packets: this.packets,
        validatedChains: this.chains, endpoints, configuredRootAnchors: DEFAULT_ROOT_ANCHORS,
        note: 'Resolver assertions and recorded packets are not independently validated chains. Live data is not a trusted timestamp.' },
      https: { lookups: report.httpsLookups, confirmations: this.confirmations },
      archives: { status: archiveState(this.checks), checks: this.checks, captures: this.captures,
        note: 'The SDPP relay supplies capture bytes and dates. Listings alone are not evidence. A missing lookup does not mean no witness exists.' },
      omissions: [...this.omissions],
    };
  }
}

export type Receipt = Awaited<ReturnType<ReceiptRun['snapshot']>>;
export type RenderPdf = (receipt: Receipt, json: Uint8Array) => Promise<Uint8Array>;

function save(bytes: Uint8Array, filename: string, type: string) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type }));
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}

export function offerReceipt(target: HTMLElement, name: string, snapshot: Promise<Receipt>, renderPdf: RenderPdf) {
  const panel = document.createElement('section');
  panel.className = 'receipt';
  panel.setAttribute('aria-label', 'Verification receipt');
  const status = element('p', '');
  status.setAttribute('role', 'status');
  const label = element('label', '');
  label.className = 'check-row';
  const include = document.createElement('input');
  include.type = 'checkbox';
  label.append(include, 'Include the file name');
  const actions = element('div', '');
  actions.className = 'receipt-actions';
  const pdf = element('button', 'Download PDF receipt');
  const json = element('button', 'Download JSON evidence');
  pdf.type = json.type = 'button';
  pdf.disabled = json.disabled = true;
  actions.append(pdf, json);
  panel.append(element('h3', 'Verification receipt'),
    element('p', 'An unsigned local report, not a certificate. The PDF includes the JSON. Both can reveal file hashes, your expected domain, source URLs and public records. Neither includes the document.'),
    label, actions, status);
  target.append(panel);
  void snapshot.then(receipt => {
    if (!panel.isConnected) return;
    pdf.disabled = json.disabled = false;
    async function exportFile(asPdf: boolean) {
      include.disabled = pdf.disabled = json.disabled = true;
      status.textContent = asPdf ? 'Preparing PDF…' : '';
      try {
        const data = { ...receipt, file: { ...receipt.file, name: include.checked ? name : null } };
        const bytes = utf8.encode(JSON.stringify(data, null, 2) + '\n');
        if (bytes.length > 8 * 1024 * 1024) throw new Error('Receipt exceeds the 8 MiB export limit.');
        const output = asPdf ? await renderPdf(data, bytes) : bytes;
        if (!panel.isConnected) return;
        const stem = include.checked ? `${name}.sdpp-receipt` : 'sdpp-receipt';
        const ext = asPdf ? 'pdf' : 'json';
        save(output, `${stem}.${ext}`, `application/${ext}`);
        status.textContent = '';
      } catch (error) {
        status.textContent = `Could not create the ${asPdf ? 'PDF' : 'JSON'}: ${message(error)}`;
      } finally {
        include.disabled = pdf.disabled = json.disabled = false;
      }
    }
    pdf.addEventListener('click', () => void exportFile(true));
    json.addEventListener('click', () => void exportFile(false));
  }, error => { status.textContent = `Receipt unavailable: ${message(error)}`; });
}
