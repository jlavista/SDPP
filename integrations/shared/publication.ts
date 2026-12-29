import { algorithmSpec, FormatError, parseHttpsBody } from '../../web/core';
import { inputDomain } from '../../web/results';

/** A textarea accepts a JSON line; only complete bodies go to the file parser. */
export function formBody(value: string) {
  return value.endsWith('\n') ? value : value + '\n';
}

export function readRecord(body: string, domain: string, selector: string) {
  const record = parseHttpsBody(body);
  if (!record || !algorithmSpec(record.algorithm)) throw new FormatError('Malformed publisher JSON record');
  if (record.domain !== inputDomain(domain)) throw new FormatError('Domain mismatch');
  if (record.selector !== selector) throw new FormatError('Selector mismatch');
  return { line: record.line, dns: record.dnsLine, algorithm: record.algorithm, ph: record.fingerprint, notAfter: record.notAfter };
}
