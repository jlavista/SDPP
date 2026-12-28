<?php

declare(strict_types=1);

namespace Drupal\sdpp\Service;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\File\FileSystemInterface;
use Drupal\Core\Logger\LoggerChannelFactoryInterface;
use Drupal\Core\Site\Settings;
use Drupal\file\FileInterface;

/**
 * Signs Drupal files using the standalone `sdpp` CLI binary.
 *
 * Private key path and passphrase are read exclusively from settings.php or
 * environment variables — never stored in Drupal configuration YAML:
 *   $settings['sdpp_cli_path'] = '/usr/local/bin/sdpp';
 *   $settings['sdpp_key_path'] = '/path/outside/webroot/press1.pem';
 *   $settings['sdpp_key_passphrase'] = 'your-passphrase';
 *
 * The key file's SDPP-Domain and SDPP-Selector lines name what it signs as.
 * Signing fails closed unless they name the configured domain and active
 * selector, whose published key record the CLI's result must also match.
 */
final class SdppSigner {
  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    private readonly FileSystemInterface $fileSystem,
    private readonly LoggerChannelFactoryInterface $loggerFactory,
    private readonly SdppValidator $validator,
  ) {}

  public function getCliPath(): string {
    $fromSettings = Settings::get('sdpp_cli_path');
    if (is_string($fromSettings) && $fromSettings !== '') {
      return $fromSettings;
    }
    $env = getenv('SDPP_CLI_PATH');
    if (is_string($env) && $env !== '') {
      return $env;
    }
    $cfg = $this->configFactory->get('sdpp.settings')->get('cli_path');
    return is_string($cfg) ? trim($cfg) : '';
  }

  public function getKeyPath(): string {
    $fromSettings = Settings::get('sdpp_key_path');
    if (is_string($fromSettings) && $fromSettings !== '') {
      return $fromSettings;
    }
    $env = getenv('SDPP_KEY_PATH');
    return is_string($env) ? $env : '';
  }

  private function getKeyPassphrase(): string {
    $fromSettings = Settings::get('sdpp_key_passphrase');
    if (is_string($fromSettings)) {
      return $fromSettings;
    }
    $env = getenv('SDPP_KEY_PASSPHRASE');
    return is_string($env) ? $env : '';
  }

  /**
   * Reads the domain and selector the key file at sdpp_key_path signs as, without its passphrase.
   *
   * @return array{domain: string, selector: string, encrypted: bool}|null
   *   NULL when the file has no valid label.
   */
  public function getKeyLabel(): ?array {
    $path = $this->getKeyPath();
    if ($path === '' || !is_file($path) || !is_readable($path)) {
      return NULL;
    }
    $bytes = @file_get_contents($path, FALSE, NULL, 0, SdppValidator::MAX_KEY_FILE + 1);
    return is_string($bytes) ? $this->validator->parseKeyFileLabel($bytes) : NULL;
  }

  /**
   * Compares the key file's label with the configured domain and active selector.
   *
   * The active selector's published key record must also be able to sign.
   *
   * @return array{domain: string, selector: string, txt: string, keyName: string, problem: string}
   *   The problem is empty when the key may sign.
   */
  public function checkIdentity(): array {
    $config = $this->configFactory->get('sdpp.settings');
    $domain = $this->validator->normalizeDomain((string) $config->get('domain'));
    $selector = strtolower(trim((string) $config->get('active_selector')));
    $selectors = $config->get('selectors');
    $txt = is_array($selectors) ? \SdppPublication::dns($selectors, $domain, $selector) : '';
    $label = $this->getKeyLabel();
    $site = $selector . '._sdpp.' . $domain;
    $identity = [
      'domain' => $domain,
      'selector' => $selector,
      'txt' => $txt,
      'keyName' => $label === NULL ? '' : $label['selector'] . '._sdpp.' . $label['domain'],
      'problem' => '',
    ];
    if (!$this->validator->isValidDomain($domain) || !$this->validator->isValidSelector($selector)) {
      $identity['problem'] = 'Invalid SDPP domain or selector configuration.';
    }
    elseif (!$this->validator->isActiveKeyRecord($txt)) {
      $identity['problem'] = $site . ' has no active key record. Publish a key record without a retirement cutoff and make it the active selector.';
    }
    elseif ($label === NULL) {
      $identity['problem'] = 'The key file at sdpp_key_path must begin with the lines "SDPP-Domain: ' . $domain
        . '" and "SDPP-Selector: ' . $selector . '", then an empty line and one PEM private key. Nothing is signed until it does.';
    }
    elseif ($label['domain'] !== $domain || $label['selector'] !== $selector) {
      $identity['problem'] = 'The key file at sdpp_key_path signs as ' . $identity['keyName'] . ', but this site signs as '
        . $site . '. Nothing is signed until they match.';
    }
    return $identity;
  }

  /**
   * Checks that the sdpp CLI signed as the configured identity with the published key.
   *
   * @param mixed $result
   *   Decoded `sdpp sign --json` output.
   *
   * @return string
   *   Why no file may be replaced, or an empty string.
   */
  public function resultProblem($result, string $domain, string $selector, string $txt): string {
    if (!is_array($result) || !in_array($result['mode'] ?? NULL, ['embedded', 'detached'], TRUE)) {
      return 'Unexpected sdpp CLI JSON output; refusing to overwrite file.';
    }
    if (($result['domain'] ?? NULL) !== $domain || ($result['selector'] ?? NULL) !== $selector || ($result['dns_txt'] ?? NULL) !== $txt) {
      return 'The sdpp CLI did not sign as ' . $selector . '._sdpp.' . $domain . ' with its published key; the file was left unchanged.';
    }
    return '';
  }

  /**
   * Reports whether CLI signing is ready on this Drupal server.
   *
   * Ready also requires the key file to sign as the active key; its name comes from the key file's label.
   *
   * @return array{ready: bool, keyName: string, message: string}
   */
  public function getStatus(): array {
    $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));
    if (!function_exists('proc_open') || in_array('proc_open', $disabled, TRUE)) {
      return ['ready' => FALSE, 'keyName' => '', 'message' => 'proc_open() is disabled on this PHP host; serve /.well-known/sdpp/ here and sign files offline with SDPP Desktop or CLI.'];
    }
    $cli = $this->getCliPath();
    if ($cli === '' || !is_file($cli) || !is_executable($cli)) {
      return ['ready' => FALSE, 'keyName' => '', 'message' => 'Install the standalone sdpp CLI and set $settings["sdpp_cli_path"] (or the CLI path below) to enable automatic upload signing.'];
    }
    $key = $this->getKeyPath();
    if ($key === '' || !is_file($key) || !is_readable($key)) {
      return ['ready' => FALSE, 'keyName' => '', 'message' => 'sdpp CLI detected. Set $settings["sdpp_key_path"] (outside webroot) and $settings["sdpp_key_passphrase"] in settings.php to enable auto-signing.'];
    }
    $identity = $this->checkIdentity();
    if ($identity['problem'] !== '') {
      return ['ready' => FALSE, 'keyName' => $identity['keyName'], 'message' => $identity['problem']];
    }
    return [
      'ready' => TRUE,
      'keyName' => $identity['keyName'],
      'message' => 'Automatic server-side sdpp CLI signing is ready. It signs as ' . $identity['keyName'] . '.',
    ];
  }

  /**
   * Signs a Drupal File entity in place (embedded) or writes an adjacent .sdpp sidecar.
   *
   * @return array{ok: bool, mode?: string, message: string}
   */
  public function signFileEntity(FileInterface $file): array {
    $realPath = $this->fileSystem->realpath($file->getFileUri());
    if (!is_string($realPath) || !is_file($realPath)) {
      return ['ok' => FALSE, 'message' => 'File cannot be resolved to a local path.'];
    }
    $result = $this->signPath($realPath);
    if ($result['ok'] && ($result['mode'] ?? '') === 'embedded') {
      clearstatcache(TRUE, $realPath);
      $newSize = filesize($realPath);
      if (is_int($newSize)) {
        $file->setSize($newSize);
        $file->save();
      }
    }
    return $result;
  }

  /**
   * Signs an arbitrary local file path via proc_open() argv array (no shell interpolation).
   *
   * The key file names the domain and selector it signs as: it must be the active key before the CLI runs, and the
   * CLI must report the same name and published key record before the file or its sidecar is replaced.
   *
   * @return array{ok: bool, mode?: string, message: string}
   */
  public function signPath(string $filePath): array {
    $status = $this->getStatus();
    if (!$status['ready']) {
      return ['ok' => FALSE, 'message' => $status['message']];
    }

    $config = $this->configFactory->get('sdpp.settings');
    $identity = $this->checkIdentity();
    $logger = $this->loggerFactory->get('sdpp');
    if ($identity['problem'] !== '') {
      $logger->warning('SDPP signing failed for @file: @msg', ['@file' => basename($filePath), '@msg' => $identity['problem']]);
      return ['ok' => FALSE, 'message' => $identity['problem']];
    }
    $domain = $identity['domain'];
    $selector = $identity['selector'];

    $cli = $this->getCliPath();
    $key = $this->getKeyPath();
    $wantEmbed = (bool) $config->get('embed');
    $wantTs = (bool) $config->get('timestamp');

    $tmpOut = $filePath . '.sdpp-tmp-' . bin2hex(random_bytes(6));
    $sidecar = $filePath . '.sdpp';

    $args = [
      $cli, 'sign', $filePath,
      '--key', $key,
      '--passphrase-env', 'SDPP_KEY_PASSPHRASE',
      '--out', $tmpOut,
      '--json',
    ];
    if ($wantEmbed) {
      $args[] = '--embed';
    }
    if (!$wantTs) {
      $args[] = '--no-timestamp';
    }

    [$code, $stdout, $stderr] = $this->runCli($args, dirname($filePath));

    if ($code !== 0 || !is_file($tmpOut)) {
      if (is_file($tmpOut)) {
        @unlink($tmpOut);
      }
      $msg = trim($stderr ?: $stdout) ?: 'sdpp signing failed.';
      $logger->warning('SDPP signing failed for @file: @msg', ['@file' => basename($filePath), '@msg' => $msg]);
      return ['ok' => FALSE, 'message' => $msg];
    }

    $decoded = json_decode($stdout, TRUE);
    $msg = $this->resultProblem($decoded, $domain, $selector, $identity['txt']);
    if ($msg !== '') {
      @unlink($tmpOut);
      $logger->warning('SDPP signing failed for @file: @msg', ['@file' => basename($filePath), '@msg' => $msg]);
      return ['ok' => FALSE, 'message' => $msg];
    }
    $actualMode = (string) $decoded['mode'];
    $name = $selector . '._sdpp.' . $domain;

    if ($wantTs && empty($decoded['timestamp']['dns_evidence'])) {
      $logger->warning('No lasting DNSSEC proof added to @file. Check DNSSEC and the timestamp authority.', ['@file' => basename($filePath)]);
    }
    if ($actualMode === 'embedded') {
      if (@rename($tmpOut, $filePath)) {
        $logger->info('Signed @file (embedded) with @sel._sdpp.@dom.', [
          '@file' => basename($filePath), '@sel' => $selector, '@dom' => $domain,
        ]);
        return ['ok' => TRUE, 'mode' => 'embedded', 'message' => 'Signed (embedded) as ' . $name . '.'];
      }
      @unlink($tmpOut);
      return ['ok' => FALSE, 'message' => 'Could not replace file with embedded signed copy.'];
    }

    // Detached signature (requested or automatic fallback for unsupported formats):
    // always move to <file>.sdpp without touching the original uploaded file.
    if (@rename($tmpOut, $sidecar)) {
      $logger->info('Signed @file (.sdpp sidecar) with @sel._sdpp.@dom.', [
        '@file' => basename($filePath), '@sel' => $selector, '@dom' => $domain,
      ]);
      return ['ok' => TRUE, 'mode' => 'detached', 'message' => 'Signed (.sdpp sidecar) as ' . $name . '.'];
    }
    @unlink($tmpOut);
    $msg = 'Could not write .sdpp sidecar file.';
    $logger->warning('SDPP signing failed for @file: @msg', ['@file' => basename($filePath), '@msg' => $msg]);
    return ['ok' => FALSE, 'message' => $msg];
  }

  /**
   * @param array<int, string> $args
   * @return array{0: int, 1: string, 2: string}
   */
  private function runCli(array $args, string $cwd): array {
    $env = $_ENV;
    $env['SDPP_KEY_PASSPHRASE'] = $this->getKeyPassphrase();
    $descriptors = [
      0 => ['pipe', 'r'],
      1 => ['pipe', 'w'],
      2 => ['pipe', 'w'],
    ];
    $proc = @proc_open($args, $descriptors, $pipes, $cwd, $env);
    if (!is_resource($proc)) {
      return [1, '', 'Failed to launch sdpp CLI process.'];
    }
    fclose($pipes[0]);
    $stdout = (string) stream_get_contents($pipes[1]);
    $stderr = (string) stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($proc);
    return [$code, $stdout, $stderr];
  }
}
