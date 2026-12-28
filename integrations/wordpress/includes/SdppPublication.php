<?php

declare(strict_types=1);

/** Shared by the independently installable WordPress, Drupal and OJS packages. */
final class SdppPublication {
    private const DNS = '~\Av=SDPP1; a=(mldsa87|mldsa65); ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)?\z~';

    public static function normalize(string $domain): string {
        $domain = strtolower(trim($domain));
        if (str_ends_with($domain, '.') && !str_ends_with($domain, '..')) {
            $domain = substr($domain, 0, -1);
        }
        return $domain;
    }

    public static function validDomain(string $domain): bool {
        $labels = explode('.', $domain);
        if (count($labels) < 2 || strlen($domain) > 253 || preg_match('/^(?:[0-9]+|0x[0-9a-f]*)$/D', end($labels))) {
            return false;
        }
        foreach ($labels as $label) {
            if (!self::validSelector($label) || preg_match('/^(?!xn--)..--/', $label)) {
                return false;
            }
        }
        return true;
    }

    public static function validSelector(string $s): bool {
        return (bool) preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $s);
    }

    private static function checkOwner(string $d, string $s): void {
        if (!self::validDomain($d) || strlen("$s._sdpp.$d") > 253) {
            throw new InvalidArgumentException('Invalid signing domain.');
        }
        if (!self::validSelector($s)) {
            throw new InvalidArgumentException('Invalid selector.');
        }
        if (preg_match('/(?:^|\.)xn--/', $d)) {
            if (!function_exists('idn_to_ascii')) {
                throw new InvalidArgumentException('Enable PHP intl to publish an IDNA domain.');
            }
            $unicode = idn_to_utf8($d, IDNA_NONTRANSITIONAL_TO_UNICODE | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ);
            if (!$unicode || idn_to_ascii($unicode, IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES) !== $d ||
                preg_match('/[^\p{Ll}\p{Lu}\p{Lo}\p{Lm}\p{Mn}\p{Mc}\p{Nd}.\x{06fd}\x{06fe}\x{0f0b}\x{3007}\x{00b7}\x{0375}\x{05f3}\x{05f4}\x{30fb}\x{200c}\x{200d}-]/u', $unicode) ||
                preg_match('/[\x{0640}\x{07fa}\x{302e}\x{302f}\x{3031}-\x{3035}\x{303b}\x{20d0}-\x{20ff}\x{1d100}-\x{1d24f}\x{1100}-\x{11ff}\x{a960}-\x{a97f}\x{d7b0}-\x{d7ff}]/u', $unicode)) {
                throw new InvalidArgumentException('Invalid IDNA domain.');
            }
        }
    }

    private static function decode(string $value, int $length): string {
        $bytes = base64_decode($value, true);
        if ($bytes === false || strlen($bytes) !== $length || base64_encode($bytes) !== $value) {
            throw new InvalidArgumentException('Malformed Base64 or wrong length.');
        }
        return $bytes;
    }

    /** FIPS 204 public-key bytes only: 2592 for ML-DSA-87 or 1952 for ML-DSA-65. */
    public static function fingerprint(string $bytes): string {
        return base64_encode(hash('sha512', $bytes, true));
    }

    public static function stem(string $ph): string {
        $digest = self::decode($ph, 64);
        $prefix = '';
        for ($bit = 0; $bit < 100; $bit += 5) {
            $i = $bit >> 3;
            $pair = (ord($digest[$i]) << 8) | ord($digest[$i + 1]);
            $prefix .= 'abcdefghijklmnopqrstuvwxyz234567'[($pair >> (11 - ($bit % 8))) & 31];
        }
        return implode('-', str_split($prefix, 4));
    }

    public static function validDns(string $line): bool {
        if (!preg_match(self::DNS, $line, $m) || (int) ($m[3] ?? 0) > 253402300799) {
            return false;
        }
        return !isset($m[2]) || base64_encode((string) base64_decode($m[2], true)) === $m[2];
    }

    public static function canUpdate(string $previous, string $next): bool {
        return self::validDns($previous) && self::validDns($next) &&
            ($previous === $next || explode('; na=', $next, 2)[0] === $previous ||
             (str_ends_with($next, 'ph=') && str_starts_with($previous, $next)));
    }

    /** One ASCII file with at most one final LF. CRLF is only for direct HTTPS .txt confirmation. */
    public static function read(string $body, string $ext, ?string $domain = null, ?string $selector = null): array {
        if (!in_array($ext, ['txt', 'pub'], true) || strlen($body) > ($ext === 'txt' ? 512 : 4096) ||
            !preg_match('~\A(v=SDPP1; d=([a-z0-9.-]+); s=([a-z0-9-]+); a=(mldsa87|mldsa65); ([^\r\n]+))\n?\z~', $body, $m)) {
            throw new InvalidArgumentException('Malformed labeled public file.');
        }
        [, $line, $d, $s, $a, $payload] = $m;
        self::checkOwner($d, $s);
        if ($domain !== null && $domain !== $d) {
            throw new InvalidArgumentException('Domain mismatch.');
        }
        if ($selector !== null && $selector !== $s) {
            throw new InvalidArgumentException('Selector mismatch.');
        }
        if ($ext === 'pub') {
            if (!str_starts_with($payload, 'p=')) {
                throw new InvalidArgumentException('Malformed public key.');
            }
            $ph = self::fingerprint(self::decode(substr($payload, 2), $a === 'mldsa87' ? 2592 : 1952));
            return compact('d', 's', 'a', 'line', 'ph');
        }
        $dns = "v=SDPP1; a=$a; $payload";
        if (!self::validDns($dns)) {
            throw new InvalidArgumentException('Malformed key record.');
        }
        $ph = substr(explode(';', $payload, 2)[0], 3);
        return compact('d', 's', 'a', 'line', 'ph', 'dns');
    }

    private static function publicKey(string $body, array $record): string {
        $pub = self::read($body, 'pub', $record['d'], $record['s']);
        if ($pub['a'] !== $record['a']) {
            throw new InvalidArgumentException('Public key algorithm mismatch.');
        }
        if (!hash_equals($record['ph'], $pub['ph'])) {
            throw new InvalidArgumentException('Public key hash mismatch.');
        }
        return $pub['line'];
    }

    /** Index one domain, rejecting malformed persisted settings, ambiguous paths and selector relabeling. */
    public static function index(array $entries, string $domain): array {
        $index = [];
        foreach ($entries as $name => $entry) {
            if (!is_array($entry) || ($entry['d'] ?? null) !== $domain || ($entry['s'] ?? null) !== (string) $name ||
                !is_string($entry['ph'] ?? null) || !is_string($entry['txt'] ?? null) || !is_string($entry['pub'] ?? null)) {
                throw new InvalidArgumentException('Stored domain or selector mismatch. Cannot relabel existing records.');
            }
            $record = self::read($entry['txt'], 'txt', $domain, (string) $name);
            if ($record['line'] !== $entry['txt'] || ($record['ph'] !== '' && $record['ph'] !== $entry['ph']) ||
                ($entry['pub'] !== '' && self::publicKey($entry['pub'], $record) !== $entry['pub'])) {
                throw new InvalidArgumentException('Inconsistent stored key record.');
            }
            $stem = self::stem($entry['ph']);
            if (isset($index[$stem])) {
                throw new InvalidArgumentException("Conflicting records at $stem.txt.");
            }
            $index[$stem] = ['dns' => $record['dns']] + $entry;
        }
        return $index;
    }

    public static function merge(array $entries, string $d, string $s, string $txt, string $pub): array {
        self::checkOwner($d, $s);
        $index = self::index($entries, $d);
        $record = self::read($txt, 'txt', $d, $s);
        $old = $entries[$s] ?? null;
        if ($old && !self::canUpdate($index[self::stem($old['ph'])]['dns'], $record['dns'])) {
            throw new InvalidArgumentException('Selector already in use. Do not replace the key or change a cutoff; use a fresh selector.');
        }
        $ph = $record['ph'] !== '' ? $record['ph'] : ($old['ph'] ?? '');
        if ($ph === '') {
            throw new InvalidArgumentException('Cannot revoke without the previous key fingerprint.');
        }
        $stem = self::stem($ph);
        if (isset($index[$stem]) && $index[$stem]['s'] !== $s) {
            throw new InvalidArgumentException("Conflicting selectors or digests at $stem.txt.");
        }
        $txt = $record['line'];
        if ($record['ph'] === '') {
            if ($pub !== '' && $pub !== $old['pub']) {
                throw new InvalidArgumentException('Omit the public key when revoking.');
            }
            $pub = '';
        } elseif ($pub === '' || $pub === ($old['pub'] ?? null)) {
            $pub = $old['pub'] ?? '';
        } else {
            $pub = self::publicKey($pub, $record);
        }
        $entries[$s] = compact('d', 's', 'ph', 'txt', 'pub');
        return $entries;
    }

    public static function dns(array $entries, string $domain, string $selector): string {
        if (!isset($entries[$selector])) {
            return '';
        }
        try {
            $index = self::index($entries, $domain);
            return $index[self::stem($entries[$selector]['ph'])]['dns'];
        } catch (InvalidArgumentException $e) {
            return '';
        }
    }

    public static function body(array $entries, string $host, string $stem, string $ext): ?string {
        if (!preg_match('/^[a-z2-7]{4}(?:-[a-z2-7]{4}){4}$/D', $stem) || !in_array($ext, ['txt', 'pub'], true)) {
            return null;
        }
        try {
            $line = self::index($entries, $host)[$stem][$ext] ?? '';
            return $line !== '' ? $line . "\n" : null;
        } catch (InvalidArgumentException $e) {
            return null;
        }
    }
}
