<?php

/**
 * @file plugins/generic/sdpp/SdppValidator.php
 * Input validators matching draft-lavista-sdpp-03 ABNF rules.
 */

declare(strict_types=1);

final class SdppValidator {
    private const SELECTOR_REGEX   = '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/';
    private const KEY_RECORD_REGEX = '/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+\/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/';
    private const MAX_UNIX_TIME    = 253402300799;
    private const BASE64_REGEX     = '/^[A-Za-z0-9+\/]+={0,2}$/';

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

    public static function isValidPublicKey(string $pub): bool {
        $trimmed = trim($pub);
        $len = strlen($trimmed);
        return $len >= 2500 && $len <= 4096 && (bool) preg_match(self::BASE64_REGEX, $trimmed);
    }
}
