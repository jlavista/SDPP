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

    /** Match bytes, not decoded JSON: member order, escaping, number spelling and final LF are significant. */
    public static function read(string $body, ?string $domain = null, ?string $selector = null): array {
        if (strlen($body) > 4096 || !preg_match(
            '~\A\{"v":"SDPP1","d":"([a-z0-9.-]+)","s":"([a-z0-9-]+)","a":"(mldsa87|mldsa65)",' .
            '(?:"p":"([A-Za-z0-9+/]+={0,2})","ph":"([A-Za-z0-9+/]{86}==)"(?:,"na":(0|[1-9][0-9]{0,11}))?|"ph":"")\}\n\z~',
            $body, $m)) {
            throw new InvalidArgumentException('Malformed publisher JSON record.');
        }
        [, $d, $s, $a] = $m;
        self::checkOwner($d, $s);
        if ($domain !== null && $domain !== $d) {
            throw new InvalidArgumentException('Domain mismatch.');
        }
        if ($selector !== null && $selector !== $s) {
            throw new InvalidArgumentException('Selector mismatch.');
        }
        $ph = $m[5] ?? '';
        if ($ph !== '' && !hash_equals($ph, self::fingerprint(self::decode($m[4], $a === 'mldsa87' ? 2592 : 1952)))) {
            throw new InvalidArgumentException('Public key hash mismatch.');
        }
        $dns = "v=SDPP1; a=$a; ph=$ph" . (isset($m[6]) ? '; na=' . $m[6] : '');
        if (!self::validDns($dns)) {
            throw new InvalidArgumentException('Malformed key record.');
        }
        $line = substr($body, 0, -1);
        return compact('d', 's', 'a', 'line', 'ph', 'dns');
    }

    /** Preview 9 stored lines only. An absent public key reserves its name but cannot produce JSON. */
    private static function legacy(array $entry): array {
        ['d' => $d, 's' => $s] = $entry;
        self::checkOwner($d, $s);
        $entry += ['pub' => ''];
        $prefix = "v=SDPP1; d=$d; s=$s; ";
        if (!is_string($entry['txt'] ?? null) || !is_string($entry['pub']) ||
            !str_starts_with($entry['txt'], $prefix) || strlen($entry['pub']) > 4096) {
            throw new InvalidArgumentException('Malformed legacy publication.');
        }
        $dns = 'v=SDPP1; ' . substr($entry['txt'], strlen($prefix));
        if (!self::validDns($dns) || !preg_match(self::DNS, $dns, $m)) {
            throw new InvalidArgumentException('Malformed legacy DNS record.');
        }
        $a = $m[1];
        $ph = $m[2] ?? '';
        if ($entry['pub'] === '' && $ph !== '') {
            return ['dns' => $dns, 'ph' => $ph, 'line' => ''];
        }
        $fields = compact('d', 's', 'a');
        if ($entry['pub'] !== '') {
            $keyPrefix = $prefix . "a=$a; p=";
            if ($ph === '' || !str_starts_with($entry['pub'], $keyPrefix)) {
                throw new InvalidArgumentException('Inconsistent legacy public key.');
            }
            $fields['p'] = substr($entry['pub'], strlen($keyPrefix));
        }
        $fields['ph'] = $ph;
        if (isset($m[3])) {
            $fields['na'] = (int) $m[3];
        }
        $line = json_encode(['v' => 'SDPP1'] + $fields, JSON_UNESCAPED_SLASHES);
        return self::read($line . "\n", $d, $s);
    }

    /** Index one domain, rejecting malformed persisted settings, ambiguous paths and selector relabeling. */
    public static function index(array $entries, string $domain): array {
        $index = [];
        foreach ($entries as $name => $entry) {
            if (!is_array($entry) || ($entry['d'] ?? null) !== $domain || ($entry['s'] ?? null) !== (string) $name ||
                !is_string($entry['ph'] ?? null)) {
                throw new InvalidArgumentException('Stored domain or selector mismatch. Cannot relabel existing records.');
            }
            if (array_key_exists('json', $entry)) {
                if (!is_string($entry['json']) || array_key_exists('txt', $entry) || array_key_exists('pub', $entry)) {
                    throw new InvalidArgumentException('Ambiguous stored key record.');
                }
                $record = self::read($entry['json'] . "\n", $domain, (string) $name);
            } else {
                $record = self::legacy($entry);
            }
            if ($record['ph'] !== '' && $record['ph'] !== $entry['ph']) {
                throw new InvalidArgumentException('Inconsistent stored key record.');
            }
            $stem = self::stem($entry['ph']);
            if (isset($index[$stem])) {
                throw new InvalidArgumentException("Conflicting records at $stem.json.");
            }
            $index[$stem] = ['dns' => $record['dns'], 'json' => $record['line']] + $entry;
        }
        return $index;
    }

    public static function merge(array $entries, string $d, string $s, string $body): array {
        $index = self::index($entries, $d);
        $record = self::read($body, $d, $s);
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
            throw new InvalidArgumentException("Conflicting selectors or digests at $stem.json.");
        }
        $json = $record['line'];
        $entries[$s] = compact('d', 's', 'ph', 'json');
        return $entries;
    }

    private static function field(array $entries, string $domain, string $selector, string $field): string {
        if (!isset($entries[$selector])) {
            return '';
        }
        try {
            $index = self::index($entries, $domain);
            return $index[self::stem($entries[$selector]['ph'])][$field];
        } catch (InvalidArgumentException $e) {
            return '';
        }
    }

    public static function dns(array $entries, string $domain, string $selector): string {
        return self::field($entries, $domain, $selector, 'dns');
    }

    public static function jsonLine(array $entries, string $domain, string $selector): string {
        return self::field($entries, $domain, $selector, 'json');
    }

    /** HTML forms submit textarea line breaks as CRLF. Never normalize downloaded files. */
    public static function formBody(string $value): string {
        if (str_ends_with($value, "\r\n")) {
            return substr($value, 0, -2) . "\n";
        }
        return str_ends_with($value, "\n") ? $value : $value . "\n";
    }

    public static function body(array $entries, string $host, string $stem): ?string {
        if (!preg_match('/^[a-z2-7]{4}(?:-[a-z2-7]{4}){4}$/D', $stem)) {
            return null;
        }
        try {
            $line = self::index($entries, $host)[$stem]['json'] ?? '';
            return $line !== '' ? $line . "\n" : null;
        } catch (InvalidArgumentException $e) {
            return null;
        }
    }
}
