// Verifies a whole file: with its detached sidecar when one is given, otherwise with its embedded signature.
// Shared by the conformance checks (web/fixtures.ts) and the Node.js library's verify().
import { fileReport, FormatError, verify, type Report, type VerifyOptions } from './core';
import { detect, extract, UnsupportedProfile } from './embed';

export interface InputVerifyOptions extends Omit<VerifyOptions, 'binding'> {
  /** A detached `.sdpp` sidecar; when given, an embedded block is not evaluated. */
  sidecar?: Uint8Array | null;
  /** Routes text formats (.html, .js, .css, .json) that carry no signature yet. */
  filename?: string;
}

export async function verifyInput(file: Uint8Array, options: InputVerifyOptions): Promise<Report> {
  const { sidecar, filename, ...rest } = options;
  if (sidecar !== undefined && sidecar !== null) return verify(file, sidecar, rest);
  let found;
  try { found = await extract(file, filename); } catch (error) {
    if (!(error instanceof FormatError)) throw error;
    const binding = detect(file, filename)?.name ?? 'detached';
    return fileReport(binding, error instanceof UnsupportedProfile ? 'Unable to verify' : 'Invalid', error.message);
  }
  if (!found?.payload) {
    return fileReport(found?.binding ?? 'detached', 'Unsigned',
      found ? 'No embedded SDPP signature and no sidecar' : 'No sidecar, and the file type cannot carry an embedded signature');
  }
  return verify(found.content, found.payload, { ...rest, binding: found.binding });
}
