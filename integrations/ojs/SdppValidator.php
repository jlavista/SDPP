<?php

/**
 * @file plugins/generic/sdpp/SdppValidator.php
 * Input validators matching draft-lavista-sdpp-04 ABNF rules.
 */

declare(strict_types=1);

final class SdppValidator {
    /** Maximum size of a private key file in octets. */
    public const MAX_KEY_FILE      = 16384;
    private const SELECTOR_REGEX   = '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/';
    private const KEY_RECORD_REGEX = '/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+\/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/';
    private const MAX_UNIX_TIME    = 253402300799;
    private const BASE64_REGEX     = '/^[A-Za-z0-9+\/]+={0,2}$/';
    private const KEY_LABEL_REGEX  = '/\ASDPP-Domain: ([^\n]*)\nSDPP-Selector: ([^\n]*)\n\n/';
    private const KEY_BLOCK_REGEX  = '/\A-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+\/=]+\n)+-----END \1-----\n*\z/';

    public static function normalizeDomain(string $domain): string {
        $d = strtolower(trim($domain));
        $d = preg_replace('/^https?:\/\//', '', $d) ?? $d;
        $d = preg_replace('/\/.*$/', '', $d) ?? $d;
        return rtrim($d, '.');
    }

    public static function isValidDomain(string $domain): bool {
        $d = self::normalizeDomain($domain);
        if ($d === '' || strlen($d) > 253 || strpos($d, '.') === false) {
            return false;
        }
        foreach (explode('.', $d) as $label) {
            if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $label)) {
                return false;
            }
        }
        return true;
    }

    public static function isValidSelector(string $selector): bool {
        return (bool) preg_match(self::SELECTOR_REGEX, $selector);
    }

    public static function isValidKeyRecord(string $line): bool {
        if (!preg_match(self::KEY_RECORD_REGEX, trim($line), $m)) {
            return false;
        }
        if (isset($m[2]) && $m[2] !== '' && (int) $m[2] > self::MAX_UNIX_TIME) {
            return false;
        }
        return true;
    }

    public static function isRevocationRecord(string $line): bool {
        return (bool) preg_match('/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=$/', trim($line));
    }

    public static function canUpdateKeyRecord(string $previous, string $next): bool {
        if (!self::isValidKeyRecord($next)) {
            return false;
        }
        return $next === $previous || explode('; na=', $next, 2)[0] === $previous
            || (self::isRevocationRecord($next) && str_starts_with($previous, $next));
    }

    /** A key record that may sign new files: valid, not revoked and without a retirement cutoff. */
    public static function isActiveKeyRecord(string $line): bool {
        return self::isValidKeyRecord($line) && !self::isRevocationRecord($line) && strpos($line, '; na=') === false;
    }

    /**
     * Reads the label of a private key file without its passphrase: the lines "SDPP-Domain: <domain>" and
     * "SDPP-Selector: <selector>", an empty line, then one PEM private key and nothing else. The label says which name
     * the key signs as; it is not authenticated. The sdpp CLI also checks the IDNA validity of xn-- labels.
     *
     * @return array{domain: string, selector: string, encrypted: bool}|null Null for anything else.
     */
    public static function parseKeyFileLabel(string $bytes): ?array {
        if (strlen($bytes) > self::MAX_KEY_FILE) {
            return null;
        }
        $text = str_replace("\r\n", "\n", $bytes);
        if (!preg_match(self::KEY_LABEL_REGEX, $text, $label)
            || !preg_match(self::KEY_BLOCK_REGEX, substr($text, strlen($label[0])), $block)) {
            return null;
        }
        [, $domain, $selector] = $label;
        $labels = explode('.', $domain);
        if (!self::isValidDomain($domain) || self::normalizeDomain($domain) !== $domain || !self::isValidSelector($selector)
            || strlen($selector . '._sdpp.' . $domain) > 253 || preg_match('/^(?:[0-9]+|0x[0-9a-f]*)$/', (string) end($labels))
            || preg_grep('/^(?!xn--)..--/', $labels)) {
            return null;
        }
        return ['domain' => $domain, 'selector' => $selector, 'encrypted' => $block[1] !== 'PRIVATE KEY'];
    }

    public static function isValidPublicKey(string $pub): bool {
        $trimmed = trim($pub);
        $len = strlen($trimmed);
        return $len >= 2500 && $len <= 4096 && (bool) preg_match(self::BASE64_REGEX, $trimmed);
    }
}
