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
   * Reports whether CLI signing is ready on this Drupal server.
   *
   * @return array{ready: bool, message: string}
   */
  public function getStatus(): array {
    $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));
    if (!function_exists('proc_open') || in_array('proc_open', $disabled, TRUE)) {
      return ['ready' => FALSE, 'message' => 'proc_open() is disabled on this PHP host; serve /.well-known/sdpp/ here and sign files offline with SDPP Desktop or CLI.'];
    }
    $cli = $this->getCliPath();
    if ($cli === '' || !is_file($cli) || !is_executable($cli)) {
      return ['ready' => FALSE, 'message' => 'Install the standalone sdpp CLI and set $settings["sdpp_cli_path"] (or the CLI path below) to enable automatic upload signing.'];
    }
    $key = $this->getKeyPath();
    if ($key === '' || !is_file($key) || !is_readable($key)) {
      return ['ready' => FALSE, 'message' => 'sdpp CLI detected. Set $settings["sdpp_key_path"] (outside webroot) and $settings["sdpp_key_passphrase"] in settings.php to enable auto-signing.'];
    }
    return ['ready' => TRUE, 'message' => 'Automatic server-side sdpp CLI signing is ready.'];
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
   * @return array{ok: bool, mode?: string, message: string}
   */
  public function signPath(string $filePath): array {
    $status = $this->getStatus();
    if (!$status['ready']) {
      return ['ok' => FALSE, 'message' => $status['message']];
    }

    $config = $this->configFactory->get('sdpp.settings');
    $domain = $this->validator->normalizeDomain((string) $config->get('domain'));
    $selector = strtolower(trim((string) $config->get('active_selector')));
    if (!$this->validator->isValidDomain($domain) || !$this->validator->isValidSelector($selector)) {
      return ['ok' => FALSE, 'message' => 'Invalid SDPP domain or selector configuration.'];
    }

    $cli = $this->getCliPath();
    $key = $this->getKeyPath();
    $wantEmbed = (bool) $config->get('embed');
    $wantTs = (bool) $config->get('timestamp');

    $tmpOut = $filePath . '.sdpp-tmp-' . bin2hex(random_bytes(6));
    $sidecar = $filePath . '.sdpp';

    $args = [
      $cli, 'sign', $filePath,
      '--domain', $domain,
      '--selector', $selector,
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
    $logger = $this->loggerFactory->get('sdpp');

    if ($code !== 0 || !is_file($tmpOut)) {
      if (is_file($tmpOut)) {
        @unlink($tmpOut);
      }
      $msg = trim($stderr ?: $stdout) ?: 'sdpp signing failed.';
      $logger->warning('SDPP signing failed for @file: @msg', ['@file' => basename($filePath), '@msg' => $msg]);
      return ['ok' => FALSE, 'message' => $msg];
    }

    $decoded = json_decode($stdout, TRUE);
    $actualMode = is_array($decoded) && isset($decoded['mode']) ? (string) $decoded['mode'] : '';
    if (!in_array($actualMode, ['embedded', 'detached'], TRUE)) {
      @unlink($tmpOut);
      $msg = 'Unexpected sdpp CLI JSON output; refusing to overwrite file.';
      $logger->warning('SDPP signing failed for @file: @msg', ['@file' => basename($filePath), '@msg' => $msg]);
      return ['ok' => FALSE, 'message' => $msg];
    }

    if ($wantTs && empty($decoded['timestamp']['dns_evidence'])) {
      $logger->warning('No lasting DNSSEC proof added to @file. Check DNSSEC and the timestamp authority.', ['@file' => basename($filePath)]);
    }
    if ($actualMode === 'embedded') {
      if (@rename($tmpOut, $filePath)) {
        $logger->info('Signed @file (embedded) with @sel._sdpp.@dom.', [
          '@file' => basename($filePath), '@sel' => $selector, '@dom' => $domain,
        ]);
        return ['ok' => TRUE, 'mode' => 'embedded', 'message' => 'Signed (embedded).'];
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
      return ['ok' => TRUE, 'mode' => 'detached', 'message' => 'Signed (.sdpp sidecar).'];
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
