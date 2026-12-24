<?php
/**
 * Input validation helpers matching draft-lavista-sdpp-03 ABNF rules.
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class SDPP_Validator {
    private const SELECTOR_REGEX   = '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/';
    private const KEY_RECORD_REGEX = '/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+\/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/';
    private const MAX_UNIX_TIME    = 253402300799;
    private const BASE64_REGEX     = '/^[A-Za-z0-9+\/]+={0,2}$/';

    public static function normalize_domain(string $domain): string {
        $d = strtolower(trim($domain));
        $d = preg_replace('/^https?:\/\//', '', $d) ?? $d;
        $d = preg_replace('/\/.*$/', '', $d) ?? $d;
        return rtrim($d, '.');
    }

    public static function is_valid_domain(string $domain): bool {
        $d = self::normalize_domain($domain);
        if ($d === '' || strlen($d) > 253 || !str_contains($d, '.')) {
            return false;
        }
        $labels = explode('.', $d);
        foreach ($labels as $label) {
            if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $label)) {
                return false;
            }
        }
        return true;
    }

    public static function is_valid_selector(string $selector): bool {
        return (bool) preg_match(self::SELECTOR_REGEX, $selector);
    }

    public static function is_valid_key_record(string $line): bool {
        if (!preg_match(self::KEY_RECORD_REGEX, trim($line), $m)) {
            return false;
        }
        if (isset($m[2]) && $m[2] !== '' && (int) $m[2] > self::MAX_UNIX_TIME) {
            return false;
        }
        return true;
    }

    public static function is_revocation_record(string $line): bool {
        return (bool) preg_match('/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=$/', trim($line));
    }

    public static function can_update_key_record(string $previous, string $next): bool {
        if (!self::is_valid_key_record($next)) {
            return false;
        }
        return $next === $previous || explode('; na=', $next, 2)[0] === $previous
            || (self::is_revocation_record($next) && str_starts_with($previous, $next));
    }

    public static function extract_ph(string $line): string {
        if (self::is_valid_key_record($line) && preg_match('/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=([A-Za-z0-9+\/]{86}==)/', trim($line), $m)) {
            return $m[1];
        }
        return '';
    }

    /**
     * Parses a single SDPP signature record line (`v=1; a=...; d=...; s=...; p=...; t=...; bh=...; b=...`).
     *
     * @return array<string, string>|null
     */
    public static function parse_signature_record(string $line): ?array {
        $trimmed = trim($line);
        if (!str_starts_with($trimmed, 'v=1; ')) {
            return null;
        }
        $fields = [];
        foreach (explode('; ', $trimmed) as $part) {
            $eq = strpos($part, '=');
            if ($eq === false || $eq === 0) {
                return null;
            }
            $k = substr($part, 0, $eq);
            $v = substr($part, $eq + 1);
            if (isset($fields[$k])) {
                return null;
            }
            $fields[$k] = $v;
        }
        return $fields;
    }

    /**
     * Validates a single parsed SDPP signature record against the expected file SHA-512, domain, selector, and key fingerprint.
     *
     * @param array<string, string> $rec
     * @return array{ok: bool, message: string}
     */
    private static function verify_record_fields(
        array $rec,
        string $expected_bh,
        string $expected_domain,
        string $expected_selector,
        string $expected_ph
    ): array {
        $alg = $rec['a'] ?? '';
        if (!in_array($alg, ['mldsa87', 'mldsa65'], true)) {
            return ['ok' => false, 'message' => 'Signature record must use mldsa87 or mldsa65.'];
        }
        if (($rec['d'] ?? '') !== $expected_domain || ($rec['s'] ?? '') !== $expected_selector) {
            return ['ok' => false, 'message' => 'Signature domain or selector does not match this site\'s configured selector.'];
        }
        if (($rec['bh'] ?? '') !== $expected_bh) {
            return ['ok' => false, 'message' => 'Signature content digest (bh) does not match the attachment file on disk.'];
        }
        if (!preg_match('/^(0|[1-9][0-9]{0,11})$/D', $rec['t'] ?? '') || (int) $rec['t'] > 253402300799) {
            return ['ok' => false, 'message' => 'Invalid or missing signing time.'];
        }
        $pub_raw = base64_decode((string) ($rec['p'] ?? ''), true);
        $sig_raw = base64_decode((string) ($rec['b'] ?? ''), true);
        $expected_pub_len = $alg === 'mldsa87' ? 2592 : 1952;
        $expected_sig_len = $alg === 'mldsa87' ? 4627 : 3309;
        if (!is_string($pub_raw) || strlen($pub_raw) !== $expected_pub_len) {
            return ['ok' => false, 'message' => 'Embedded public key length is invalid for ' . $alg . '.'];
        }
        if (!is_string($sig_raw) || strlen($sig_raw) !== $expected_sig_len) {
            return ['ok' => false, 'message' => 'ML-DSA signature length is invalid for ' . $alg . '.'];
        }
        if ($expected_ph !== '') {
            $actual_ph = base64_encode(hash('sha512', $pub_raw, true));
            if (!hash_equals($expected_ph, $actual_ph)) {
                return ['ok' => false, 'message' => 'Signature key does not match the published key fingerprint (ph) for selector "' . $expected_selector . '".'];
            }
        }
        return ['ok' => true, 'message' => 'OK'];
    }

    /**
     * Validates a detached .sdpp sidecar against the attachment file on disk and configured selector.
     *
     * @return array{ok: bool, message: string}
     */
    public static function validate_detached_sidecar(
        string $sidecar,
        string $file_path,
        string $expected_domain,
        string $expected_selector,
        string $expected_txt
    ): array {
        $expected_ph = self::extract_ph($expected_txt);
        if ($expected_ph === '') {
            return ['ok' => false, 'message' => 'Configured selector has no active (non-revoked) public key record.'];
        }
        $hash_bin = @hash_file('sha512', $file_path, true);
        if (!is_string($hash_bin)) {
            return ['ok' => false, 'message' => 'Could not hash attachment file on disk.'];
        }
        $expected_bh = base64_encode($hash_bin);
        $lines = array_values(array_filter(
            preg_split('/\r?\n/', trim($sidecar)) ?: [],
            static fn(string $l): bool => trim($l) !== ''
        ));
        if (empty($lines)) {
            return ['ok' => false, 'message' => 'Empty SDPP sidecar.'];
        }
        $last_error = 'No matching SDPP signature record found in sidecar.';
        foreach ($lines as $line) {
            $rec = self::parse_signature_record($line);
            if ($rec === null) {
                return ['ok' => false, 'message' => 'Sidecar contains a malformed SDPP record line.'];
            }
            $check = self::verify_record_fields($rec, $expected_bh, $expected_domain, $expected_selector, $expected_ph);
            if ($check['ok']) {
                return ['ok' => true, 'message' => 'OK'];
            }
            $last_error = $check['message'];
        }
        return ['ok' => false, 'message' => $last_error];
    }

    /**
     * Validates an uploaded embedded-signed file against the original attachment bytes and configured selector.
     *
     * @return array{ok: bool, message: string}
     */
    public static function validate_embedded_upload(
        string $orig_file,
        string $tmp_signed,
        string $expected_domain,
        string $expected_selector,
        string $expected_txt
    ): array {
        $expected_ph = self::extract_ph($expected_txt);
        if ($expected_ph === '') {
            return ['ok' => false, 'message' => 'Configured selector has no active (non-revoked) public key record.'];
        }
        $orig_size = @filesize($orig_file);
        $new_size = @filesize($tmp_signed);
        if (!is_int($orig_size) || !is_int($new_size) || $new_size <= $orig_size || $new_size > $orig_size + 1048576) {
            return ['ok' => false, 'message' => 'Signed file size is outside expected SDPP embedded bounds (must add <= 1 MiB).'];
        }

        $hash_bin = @hash_file('sha512', $orig_file, true);
        if (!is_string($hash_bin)) {
            return ['ok' => false, 'message' => 'Could not hash original attachment file.'];
        }
        $expected_bh = base64_encode($hash_bin);

        $raw = @file_get_contents($tmp_signed);
        if (!is_string($raw)) {
            return ['ok' => false, 'message' => 'Could not read uploaded signed file.'];
        }

        // Reconstruct contiguous SDPP payload for GIF Application Extension sub-blocks (255-byte chunks) if present.
        $candidates = [];
        $gif_marker = "\x21\xFF\x0BSDPP    1.0";
        $gif_pos = strpos($raw, $gif_marker);
        if ($gif_pos !== false) {
            $cursor = $gif_pos + strlen($gif_marker);
            $len = strlen($raw);
            $buf = '';
            while ($cursor < $len) {
                $sz = ord($raw[$cursor]);
                $cursor++;
                if ($sz === 0 || $cursor + $sz > $len) {
                    break;
                }
                $buf .= substr($raw, $cursor, $sz);
                $cursor += $sz;
            }
            foreach (preg_split('/\r?\n/', trim($buf)) ?: [] as $line) {
                if (str_starts_with($line, 'v=1; ')) {
                    $candidates[] = $line;
                }
            }
        }

        // Match embedded ASCII record lines across PDF, PNG, JPEG, WebP, MP4, MOV, WebM, MP3, OOXML, JS, CSS, JSON.
        if (preg_match_all('/v=1; [A-Za-z0-9=; \/+:._-]{200,}/', $raw, $matches)) {
            foreach ($matches[0] as $match) {
                $candidates[] = rtrim($match, '"\'\\');
            }
        }

        if (empty($candidates)) {
            return ['ok' => false, 'message' => 'Uploaded file does not contain a valid embedded SDPP signature record.'];
        }
        $last_error = 'No embedded SDPP record matched this attachment and configured key.';
        foreach ($candidates as $line) {
            $rec = self::parse_signature_record($line);
            if ($rec === null) {
                continue;
            }
            $check = self::verify_record_fields($rec, $expected_bh, $expected_domain, $expected_selector, $expected_ph);
            if ($check['ok']) {
                return ['ok' => true, 'message' => 'OK'];
            }
            $last_error = $check['message'];
        }
        return ['ok' => false, 'message' => $last_error];
    }

    public static function is_valid_public_key(string $pub): bool {
        $trimmed = trim($pub);
        $len = strlen($trimmed);
        return $len >= 2500 && $len <= 4096 && (bool) preg_match(self::BASE64_REGEX, $trimmed);
    }

    /**
     * Returns plugin settings merged with safe defaults.
     *
     * @return array<string, mixed>
     */
    public static function get_settings(): array {
        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        $defaults = [
            'domain'          => is_string($host) ? self::normalize_domain($host) : '',
            'active_selector' => 'press1',
            'selectors'       => [],
            'auto_sign'       => false,
            'embed'           => true,
            'timestamp'       => true,
            'cli_path'        => '',
        ];
        $saved = get_option('sdpp_provenance_settings', []);
        if (!is_array($saved)) {
            $saved = [];
        }
        return array_merge($defaults, $saved);
    }
}
