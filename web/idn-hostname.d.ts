declare module 'idn-hostname' {
  export function isIdnHostname(hostname: string): boolean;
  export function uts46map(label: string): string;
  export const punycode: { toASCII(name: string): string; toUnicode(name: string): string };
}
