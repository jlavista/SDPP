<?php

/**
 * @file plugins/generic/sdpp/SdppValidator.php
 * Input validators matching draft-lavista-sdpp-05 ABNF rules.
 */

declare(strict_types=1);

if (!class_exists(SdppPublication::class, false)) {
    require_once __DIR__ . '/SdppPublication.php';
}

final class SdppValidator {
    /** Maximum size of a private key file in octets. */
    public const MAX_KEY_FILE      = 16384;
    private const KEY_LABEL_REGEX  = '/\ASDPP-Domain: ([^\n]*)\nSDPP-Selector: ([^\n]*)\n\n/';
    private const KEY_BLOCK_REGEX  = '/\A-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+\/=]+\n)+-----END \1-----\n*\z/';

    public static function normalizeDomain(string $domain): string {
        return SdppPublication::normalize($domain);
    }

    public static function isValidDomain(string $domain): bool {
        return SdppPublication::validDomain(self::normalizeDomain($domain));
    }

    public static function isValidSelector(string $selector): bool {
        return SdppPublication::validSelector($selector);
    }

    public static function isValidKeyRecord(string $line): bool {
        return SdppPublication::validDns($line);
    }

    public static function isRevocationRecord(string $line): bool {
        return self::isValidKeyRecord($line) && str_ends_with($line, 'ph=');
    }

    public static function canUpdateKeyRecord(string $previous, string $next): bool {
        return SdppPublication::canUpdate($previous, $next);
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

}
