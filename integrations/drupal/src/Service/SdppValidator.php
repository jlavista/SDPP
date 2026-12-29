<?php

declare(strict_types=1);

namespace Drupal\sdpp\Service;

use Drupal\Core\Config\StorageInterface;

if (!class_exists(\SdppPublication::class, false)) {
  require_once __DIR__ . '/SdppPublication.php';
}

/**
 * Validates domains, selectors, key records, and public keys per draft-lavista-sdpp-06.
 */
final class SdppValidator {
  public function __construct(private readonly ?StorageInterface $storage = NULL) {}

  /** Check the active storage directly, not a possibly stale configuration cache. */
  public function settingsUnchanged(array $snapshot): bool {
    return $this->storage?->read('sdpp.settings') === $snapshot;
  }

  /**
   * Maximum size of a private key file in octets.
   */
  public const MAX_KEY_FILE      = 16384;
  private const KEY_LABEL_REGEX  = '/\ASDPP-Domain: ([^\n]*)\nSDPP-Selector: ([^\n]*)\n\n/';
  private const KEY_BLOCK_REGEX  = '/\A-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+\/=]+\n)+-----END \1-----\n*\z/';

  public function normalizeDomain(string $domain): string {
    return \SdppPublication::normalize($domain);
  }

  public function isValidDomain(string $domain): bool {
    return \SdppPublication::validDomain($this->normalizeDomain($domain));
  }

  public function isValidSelector(string $selector): bool {
    return \SdppPublication::validSelector($selector);
  }

  public function isValidKeyRecord(string $line): bool {
    return \SdppPublication::validDns($line);
  }

  public function isRevocationRecord(string $line): bool {
    return $this->isValidKeyRecord($line) && str_ends_with($line, 'ph=');
  }

  public function canUpdateKeyRecord(string $previous, string $next): bool {
    return \SdppPublication::canUpdate($previous, $next);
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

}
