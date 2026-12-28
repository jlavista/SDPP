import { algorithmSpec, FormatError, MAX_HTTPS_LINE, parseHttpsRecord } from '../../web/core';
import { inputDomain } from '../../web/results';

/** Convert a labeled website record to the separate DNS field only after checking the form identity. */
export function readRecord(body: string, domain: string, selector: string) {
  const line = body.replace(/\n$/, '');
  const record = body.length <= MAX_HTTPS_LINE && parseHttpsRecord(line);
  if (!record || !algorithmSpec(record.algorithm)) throw new FormatError('Malformed labeled .txt record');
  if (record.domain !== inputDomain(domain)) throw new FormatError('Domain mismatch');
  if (record.selector !== selector) throw new FormatError('Selector mismatch');
  const dns = `v=SDPP1; a=${record.algorithm}; ph=${record.fingerprint}` +
    (record.notAfter === null ? '' : `; na=${record.notAfter}`);
  return { line, dns, algorithm: record.algorithm, ph: record.fingerprint, notAfter: record.notAfter };
}
