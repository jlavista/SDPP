import { parse, splitLines, type SdppRecord } from './core';
import { ageText, findings as registrationFindings, type Registration } from './rdap';

/** A fetch the browser refused or could not complete, typically a publisher without CORS. */
export const requestFailed = (reason: string) => /failed or timed out/.test(reason);

/** The record behind each verification result of a payload, or null where it cannot be read. */
export function signedRecords(payload: Uint8Array | undefined, count: number): (SdppRecord | null)[] {
  let lines: string[];
  try {
    lines = payload === undefined ? [] : splitLines(payload);
  } catch {
    return Array<null>(count).fill(null);
  }
  if (lines.length !== count) return Array<null>(count).fill(null);
  return lines.map(line => {
    try {
      return parse(line);
    } catch {
      return null;
    }
  });
}

/** `, <age>` for a time in the past, else ``. */
function ago(now: number, when: number): string {
  const age = ageText(now - when);
  return age === null ? '' : `, ${age}`;
}

/** `YYYY-MM-DD` (UTC). */
const registrationDay = (seconds: number) => new Date(seconds * 1000).toISOString().slice(0, 10);

export function registrationTexts(registration: Registration, now: number): string[] {
  if (registration.status === 'not-applicable') return [`not applicable: ${registration.reason}`];
  if (registration.status === 'unavailable' || registration.registered === null) return [`unavailable (${registration.reason})`];
  const host = registration.source === null ? '' : new URL(registration.source).hostname;
  return [`${registration.registrable} registered ${registrationDay(registration.registered)}${ago(now, registration.registered)} (RDAP: ${host})`,
    ...registrationFindings(registration, now).map(finding => `WARNING: ${finding}`)];
}

/** The domain age rows of one verified record; empty when its domain's registration was not checked. */
function registrationRows(record: SdppRecord | null, registrations: ReadonlyMap<string, Registration>,
  now: number): string[] {
  const registration = record ? registrations.get(record.domain) : undefined;
  if (!record || !registration) return [];
  return registrationTexts(registration, now);
}

/** A registration that was not looked up, for the reason given. */
export const unavailableRegistration = (domain: string, reason: string): Registration =>
  ({ domain, status: 'unavailable', registrable: null, registered: null, source: null, reason });

export interface Signal {
  label: string;
  rows: readonly string[];
}

export function signalRows(record: SdppRecord | null, registrations: ReadonlyMap<string, Registration>, now: number): Signal[] {
  const rows = registrationRows(record, registrations, now);
  return rows.length ? [{ label: 'Domain age', rows }] : [];
}

export function signalNote(signals: readonly (readonly Signal[])[], results: string): string | null {
  return signals.some(rows => rows.length) ? `Domain age is informational: it never changes ${results}.` : null;
}
