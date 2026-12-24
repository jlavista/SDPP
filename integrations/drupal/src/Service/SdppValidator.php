<?php

declare(strict_types=1);

namespace Drupal\sdpp\Service;

/**
 * Validates domains, selectors, key records, and public keys per draft-lavista-sdpp-03.
 */
final class SdppValidator {
  private const SELECTOR_REGEX   = '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/';
  private const KEY_RECORD_REGEX = '/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+\/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/';
  private const MAX_UNIX_TIME    = 253402300799;
  private const BASE64_REGEX     = '/^[A-Za-z0-9+\/]+={0,2}$/';

  public function normalizeDomain(string $domain): string {
    $d = strtolower(trim($domain));
    $d = preg_replace('/^https?:\/\//', '', $d) ?? $d;
    $d = preg_replace('/\/.*$/', '', $d) ?? $d;
    return rtrim($d, '.');
  }

  public function isValidDomain(string $domain): bool {
    $d = $this->normalizeDomain($domain);
    if ($d === '' || strlen($d) > 253 || !str_contains($d, '.')) {
      return FALSE;
    }
    foreach (explode('.', $d) as $label) {
      if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $label)) {
        return FALSE;
      }
    }
    return TRUE;
  }

  public function isValidSelector(string $selector): bool {
    return (bool) preg_match(self::SELECTOR_REGEX, $selector);
  }

  public function isValidKeyRecord(string $line): bool {
    if (!preg_match(self::KEY_RECORD_REGEX, trim($line), $m)) {
      return FALSE;
    }
    if (isset($m[2]) && $m[2] !== '' && (int) $m[2] > self::MAX_UNIX_TIME) {
      return FALSE;
    }
    return TRUE;
  }

  public function isRevocationRecord(string $line): bool {
    return (bool) preg_match('/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=$/', trim($line));
  }

  public function canUpdateKeyRecord(string $previous, string $next): bool {
    if (!$this->isValidKeyRecord($next)) {
      return false;
    }
    return $next === $previous || explode('; na=', $next, 2)[0] === $previous
      || ($this->isRevocationRecord($next) && str_starts_with($previous, $next));
  }

  public function isValidPublicKey(string $pub): bool {
    $trimmed = trim($pub);
    $len = strlen($trimmed);
    return $len >= 2500 && $len <= 4096 && (bool) preg_match(self::BASE64_REGEX, $trimmed);
  }
}
