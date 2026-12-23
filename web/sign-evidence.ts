import {
  archivalImprintInput, base64, digest, equalBytes, EvidenceError, fingerprint, keyCandidate, MAX_EVIDENCE_FIELDS,
  MAX_TIMESTAMPS, parse, signingInput, splitLines, utf8, verifySignature,
} from './core';
import { MAX_ARCHIVE_VERIFICATIONS_PER_RECORD, validateDnssecArchiveChain } from './dnssec-archive';
import { validateLive } from './dnssec-live';
import { makeQuery } from './doh';
import { embedPayload, extract } from './embed';
import { requestTimestamp } from './network';
import type { SignResult } from './sign-core';
import { makeTimestampRequest, publicTimestampValidator, responseToken } from './timestamps';

/** Add evidence to one intact signature, without the private key or any change to the signed bytes. */
export async function preserveEvidence(file: Uint8Array, name: string, sidecar?: Uint8Array, index?: number) {
  const embedded = sidecar ? undefined : await extract(file, name);
  const payload = sidecar ?? embedded?.payload;
  if (!payload) throw new EvidenceError('No signature to preserve');
  const lines = splitLines(payload);
  const position = index ?? lines.length - 1;
  const record = parse(lines[position]);
  const binding = embedded?.binding ?? 'detached';
  if (record.dns !== null) throw new EvidenceError('Existing DNS evidence will not be replaced');
  if (record.tokens.length >= MAX_TIMESTAMPS || record.evidence.length + 2 > MAX_EVIDENCE_FIELDS) {
    throw new EvidenceError('Not enough space for DNS evidence and a timestamp');
  }
  if (!equalBytes(record.digest, await digest(embedded?.content ?? file)) || !verifySignature(record, binding)) {
    throw new EvidenceError('File or signature does not match');
  }

  const query = makeQuery('Cloudflare', AbortSignal.timeout(10000));
  const budget = { used: 0, limit: MAX_ARCHIVE_VERIFICATIONS_PER_RECORD };
  let wire: Uint8Array | undefined;
  const answer = await validateLive(record.name, await query(record.name, 'TXT'), query, {
    fileBudget: budget, capture: bytes => { wire = bytes; },
  });
  if (!wire || answer.state !== 'secure') throw new EvidenceError('No DNSSEC-authenticated key record');
  const key = keyCandidate(answer.txt);
  if (key.revoked) throw new EvidenceError('The key is revoked');
  if (key.algorithm !== record.algorithm || key.fingerprint !== fingerprint(record.publicKey)) {
    throw new EvidenceError('DNSSEC record does not match the signing key');
  }

  const target = archivalImprintInput(signingInput(record.unsigned, binding), record.signature, wire);
  const request = makeTimestampRequest(target);
  const token = responseToken(await requestTimestamp(request), request, target);
  const proof = await publicTimestampValidator()(token, target);
  if (proof.accuracyMs == null) throw new EvidenceError('Timestamp omits accuracy');
  const upper = proof.exactTime + proof.accuracyMs;
  const chain = await validateDnssecArchiveChain(wire, record.name, proof.exactTime - proof.accuracyMs, upper,
    { fileBudget: budget });
  if (!chain.ok) throw new EvidenceError(chain.reason);
  if (key.notAfter !== null && upper > key.notAfter * 1000) throw new EvidenceError('Timestamp exceeds key retirement cutoff');

  lines[position] += `; dns=${base64(wire)}; tst=${base64(token)}`;
  parse(lines[position]);
  const records = lines.join('\n') + '\n';
  const updated = utf8.encode(records);
  splitLines(updated);
  const bytes = embedded ? await embedPayload(binding, embedded.content, updated) : updated;
  return { bytes, records, upper, renewBefore: proof.notAfter };
}

export async function addSigningEvidence(signed: SignResult, enabled: boolean) {
  if (!enabled) return { signed, archived: false, notice: 'Evidence turned off. Signed offline.' };
  try {
    const { bytes, records, upper } = await preserveEvidence(signed.file, signed.fileName, signed.sidecar);
    return {
      signed: { ...signed, records, ...(signed.mode === 'embedded' ? { file: bytes } : { sidecar: bytes }) },
      archived: true,
      notice: `The signature and authenticated DNSSEC key record existed together by ${new Date(Math.ceil(upper)).toISOString()}. Keep this copy.`,
    };
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    return { signed, archived: false, notice: `Warning: no lasting DNSSEC proof added. ${error.message}. The signature is intact.` };
  }
}
