<?php

declare(strict_types=1);

namespace Drupal\sdpp\Service;

/**
 * Validates domains, selectors, key records, and public keys per draft-lavista-sdpp-04.
 */
final class SdppValidator {
  /**
   * Maximum size of a private key file in octets.
   */
  public const MAX_KEY_FILE      = 16384;
  private const SELECTOR_REGEX   = '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/';
  private const KEY_RECORD_REGEX = '/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+\/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/';
  private const MAX_UNIX_TIME    = 253402300799;
  private const BASE64_REGEX     = '/^[A-Za-z0-9+\/]+={0,2}$/';
  private const KEY_LABEL_REGEX  = '/\ASDPP-Domain: ([^\n]*)\nSDPP-Selector: ([^\n]*)\n\n/';
  private const KEY_BLOCK_REGEX  = '/\A-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+\/=]+\n)+-----END \1-----\n*\z/';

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

  /**
   * A key record that may sign new files: valid, not revoked and without a retirement cutoff.
   */
  public function isActiveKeyRecord(string $line): bool {
    return $this->isValidKeyRecord($line) && !$this->isRevocationRecord($line) && !str_contains($line, '; na=');
  }

  /**
   * Reads the label of a private key file without its passphrase.
   *
   * The file is the lines "SDPP-Domain: <domain>" and "SDPP-Selector: <selector>", an empty line, then one PEM
   * private key and nothing else. The label says which name the key signs as; it is not authenticated. The sdpp CLI
   * also checks the IDNA validity of xn-- labels.
   *
   * @return array{domain: string, selector: string, encrypted: bool}|null
   *   NULL for anything else.
   */
  public function parseKeyFileLabel(string $bytes): ?array {
    if (strlen($bytes) > self::MAX_KEY_FILE) {
      return NULL;
    }
    $text = str_replace("\r\n", "\n", $bytes);
    if (!preg_match(self::KEY_LABEL_REGEX, $text, $label)
      || !preg_match(self::KEY_BLOCK_REGEX, substr($text, strlen($label[0])), $block)) {
      return NULL;
    }
    [, $domain, $selector] = $label;
    $labels = explode('.', $domain);
    if (!$this->isValidDomain($domain) || $this->normalizeDomain($domain) !== $domain || !$this->isValidSelector($selector)
      || strlen($selector . '._sdpp.' . $domain) > 253 || preg_match('/^(?:[0-9]+|0x[0-9a-f]*)$/', (string) end($labels))
      || preg_grep('/^(?!xn--)..--/', $labels)) {
      return NULL;
    }
    return ['domain' => $domain, 'selector' => $selector, 'encrypted' => $block[1] !== 'PRIVATE KEY'];
  }

  public function isValidPublicKey(string $pub): bool {
    $trimmed = trim($pub);
    $len = strlen($trimmed);
    return $len >= 2500 && $len <= 4096 && (bool) preg_match(self::BASE64_REGEX, $trimmed);
  }
}
