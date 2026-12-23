<?php

/**
 * @file plugins/generic/sdpp/SdppSigner.php
 * Signs published OJS PDF galleys with the standalone `sdpp` CLI.
 *
 * Private key path and passphrase are read exclusively from config.inc.php
 * under [sdpp] or environment variables — NEVER stored in the OJS database:
 *
 *   [sdpp]
 *   cli_path = "/usr/local/bin/sdpp"
 *   key_path = "/path/outside/webroot/journal1.pem"
 *   key_passphrase = "your-passphrase"
 */

declare(strict_types=1);

final class SdppSigner {
    public static function getCliPath(string $fallback = ''): string {
        $cfg = self::readConfig('cli_path');
        if ($cfg !== '') {
            return $cfg;
        }
        $env = getenv('SDPP_CLI_PATH');
        if (is_string($env) && $env !== '') {
            return $env;
        }
        return trim($fallback);
    }

    public static function getKeyPath(): string {
        $cfg = self::readConfig('key_path');
        if ($cfg !== '') {
            return $cfg;
        }
        $env = getenv('SDPP_KEY_PATH');
        return is_string($env) ? $env : '';
    }

    private static function getKeyPassphrase(): string {
        $cfg = self::readConfig('key_passphrase');
        if ($cfg !== '') {
            return $cfg;
        }
        $env = getenv('SDPP_KEY_PASSPHRASE');
        return is_string($env) ? $env : '';
    }

    private static function readConfig(string $key): string {
        if (class_exists('PKP\config\Config')) {
            $val = \PKP\config\Config::getVar('sdpp', $key, '');
            return is_string($val) ? trim($val) : '';
        }
        if (class_exists('Config')) {
            $val = \Config::getVar('sdpp', $key, '');
            return is_string($val) ? trim($val) : '';
        }
        return '';
    }

    /**
     * @return array{ready: bool, message: string}
     */
    public static function getStatus(string $cliFallback = ''): array {
        $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));
        if (!function_exists('proc_open') || in_array('proc_open', $disabled, true)) {
            return ['ready' => false, 'message' => 'proc_open() is disabled on this host; serve /.well-known/sdpp/ here and sign PDFs with SDPP Desktop or CLI before upload.'];
        }
        $cli = self::getCliPath($cliFallback);
        if ($cli === '' || !is_file($cli) || !is_executable($cli)) {
            return ['ready' => false, 'message' => 'Install the standalone sdpp CLI and set [sdpp] cli_path in config.inc.php to auto-sign PDFs on publication.'];
        }
        $key = self::getKeyPath();
        if ($key === '' || !is_file($key) || !is_readable($key)) {
            return ['ready' => false, 'message' => 'sdpp CLI detected. Set [sdpp] key_path (outside webroot) and key_passphrase in config.inc.php to enable auto-signing.'];
        }
        return ['ready' => true, 'message' => 'Automatic PDF galley signing with sdpp CLI is ready.'];
    }

    /**
     * Embeds an ML-DSA signature + RFC 3161 timestamp directly into a published PDF galley.
     *
     * @return array{ok: bool, mode?: string, message: string}
     */
    public static function signPdfInPlace(
        string $pdfPath,
        string $domain,
        string $selector,
        bool $timestamp = true,
        string $cliFallback = ''
    ): array {
        $status = self::getStatus($cliFallback);
        if (!$status['ready']) {
            return ['ok' => false, 'message' => $status['message']];
        }
        if (!is_file($pdfPath) || !is_readable($pdfPath)) {
            return ['ok' => false, 'message' => 'Galley PDF not found on disk.'];
        }

        $cleanDomain = SdppValidator::normalizeDomain($domain);
        $cleanSelector = strtolower(trim($selector));
        if (!SdppValidator::isValidDomain($cleanDomain) || !SdppValidator::isValidSelector($cleanSelector)) {
            return ['ok' => false, 'message' => 'Invalid SDPP domain or selector.'];
        }

        $cli = self::getCliPath($cliFallback);
        $key = self::getKeyPath();
        $tmpOut = $pdfPath . '.sdpp-tmp-' . bin2hex(random_bytes(6));

        $args = [
            $cli, 'sign', $pdfPath,
            '--embed',
            '--domain', $cleanDomain,
            '--selector', $cleanSelector,
            '--key', $key,
            '--passphrase-env', 'SDPP_KEY_PASSPHRASE',
            '--out', $tmpOut,
            '--json',
        ];
        if (!$timestamp) {
            $args[] = '--no-timestamp';
        }

        $env = $_ENV;
        $env['SDPP_KEY_PASSPHRASE'] = self::getKeyPassphrase();
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = @proc_open($args, $descriptors, $pipes, dirname($pdfPath), $env);
        if (!is_resource($proc)) {
            return ['ok' => false, 'message' => 'Failed to start sdpp CLI.'];
        }
        fclose($pipes[0]);
        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);

        if ($code !== 0 || !is_file($tmpOut)) {
            if (is_file($tmpOut)) {
                @unlink($tmpOut);
            }
            return ['ok' => false, 'message' => trim($stderr ?: $stdout) ?: 'sdpp PDF signing failed.'];
        }

        $decoded = json_decode($stdout, true);
        $actualMode = is_array($decoded) && isset($decoded['mode']) ? (string) $decoded['mode'] : '';
        if ($actualMode !== 'embedded') {
            // Never overwrite a PDF galley if sdpp fell back to writing a detached .sdpp text file.
            @unlink($tmpOut);
            return [
                'ok'      => false,
                'message' => 'PDF could not carry an embedded SDPP signature (mode=' . ($actualMode ?: 'unknown') . '); original PDF was left unchanged.',
            ];
        }

        if (@rename($tmpOut, $pdfPath)) {
            if ($timestamp && empty($decoded['timestamp']['dns_evidence'])) {
                error_log('[SDPP OJS] No lasting DNSSEC proof added to ' . basename($pdfPath) . '. Check DNSSEC and the timestamp authority.');
            }
            return ['ok' => true, 'mode' => 'embedded', 'message' => 'Signed PDF (embedded).'];
        }
        @unlink($tmpOut);
        return ['ok' => false, 'message' => 'Could not replace galley PDF with signed copy.'];
    }
}
