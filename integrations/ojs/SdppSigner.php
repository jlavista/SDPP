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
 *
 * The key file's SDPP-Domain and SDPP-Selector lines name what it signs as. One key path serves
 * every journal, so a galley is signed only for the journal whose domain and active selector the
 * label names, and only when the CLI's result also matches that selector's published key record.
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
     * Reads the domain and selector the key file at [sdpp] key_path signs as, without its passphrase.
     *
     * @return array{domain: string, selector: string, encrypted: bool}|null Null when the file has no valid label.
     */
    public static function getKeyLabel(): ?array {
        $path = self::getKeyPath();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return null;
        }
        $bytes = @file_get_contents($path, false, null, 0, SdppValidator::MAX_KEY_FILE + 1);
        return is_string($bytes) ? SdppValidator::parseKeyFileLabel($bytes) : null;
    }

    /**
     * Compares the key file's label with a journal's domain and active selector, whose published key record must be
     * able to sign. Problem is empty when the key may sign for that journal.
     *
     * @return array{domain: string, selector: string, txt: string, keyName: string, problem: string}
     */
    public static function checkIdentity(string $domain, string $selector, string $keyRecord): array {
        $cleanDomain = SdppValidator::normalizeDomain($domain);
        $cleanSelector = strtolower(trim($selector));
        $txt = trim($keyRecord);
        $label = self::getKeyLabel();
        $site = $cleanSelector . '._sdpp.' . $cleanDomain;
        $identity = ['domain' => $cleanDomain, 'selector' => $cleanSelector, 'txt' => $txt,
            'keyName' => $label === null ? '' : $label['selector'] . '._sdpp.' . $label['domain'], 'problem' => ''];
        if (!SdppValidator::isValidDomain($cleanDomain) || !SdppValidator::isValidSelector($cleanSelector)) {
            $identity['problem'] = 'Invalid SDPP domain or selector.';
        } elseif (!SdppValidator::isActiveKeyRecord($txt)) {
            $identity['problem'] = $site . ' has no active key record. Publish a key record without a retirement cutoff and make it the active selector.';
        } elseif ($label === null) {
            $identity['problem'] = 'The key file at [sdpp] key_path must begin with the lines "SDPP-Domain: ' . $cleanDomain
                . '" and "SDPP-Selector: ' . $cleanSelector . '", then an empty line and one PEM private key. Nothing is signed until it does.';
        } elseif ($label['domain'] !== $cleanDomain || $label['selector'] !== $cleanSelector) {
            $identity['problem'] = 'The key file at [sdpp] key_path signs as ' . $identity['keyName'] . ', but this journal signs as '
                . $site . '. Nothing is signed until they match.';
        }
        return $identity;
    }

    /**
     * Checks that the sdpp CLI embedded a signature as the journal's identity with its published key, before the
     * galley is replaced.
     *
     * @param mixed $result Decoded `sdpp sign --json` output.
     */
    public static function resultProblem($result, string $domain, string $selector, string $txt): string {
        if (!is_array($result) || !in_array($result['mode'] ?? null, ['embedded', 'detached'], true)) {
            return 'Unexpected sdpp CLI JSON output; original PDF was left unchanged.';
        }
        if (($result['domain'] ?? null) !== $domain || ($result['selector'] ?? null) !== $selector || ($result['dns_txt'] ?? null) !== $txt) {
            return 'The sdpp CLI did not sign as ' . $selector . '._sdpp.' . $domain . ' with its published key; original PDF was left unchanged.';
        }
        if ($result['mode'] !== 'embedded') {
            // Never overwrite a PDF galley if sdpp fell back to writing a detached .sdpp text file.
            return 'PDF could not carry an embedded SDPP signature (mode=' . $result['mode'] . '); original PDF was left unchanged.';
        }
        return '';
    }

    /**
     * Reports whether galleys can be signed for a journal: the CLI and key file are configured, and the key file's
     * label names the journal's domain and active selector. The key's name comes from its label, not its passphrase.
     *
     * @return array{ready: bool, keyName: string, message: string}
     */
    public static function getStatus(string $domain, string $selector, string $keyRecord, string $cliFallback = ''): array {
        $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));
        if (!function_exists('proc_open') || in_array('proc_open', $disabled, true)) {
            return ['ready' => false, 'keyName' => '', 'message' => 'proc_open() is disabled on this host; serve /.well-known/sdpp/ here and sign PDFs with SDPP Desktop or CLI before upload.'];
        }
        $cli = self::getCliPath($cliFallback);
        if ($cli === '' || !is_file($cli) || !is_executable($cli)) {
            return ['ready' => false, 'keyName' => '', 'message' => 'Install the standalone sdpp CLI and set [sdpp] cli_path in config.inc.php to auto-sign PDFs on publication.'];
        }
        $key = self::getKeyPath();
        if ($key === '' || !is_file($key) || !is_readable($key)) {
            return ['ready' => false, 'keyName' => '', 'message' => 'sdpp CLI detected. Set [sdpp] key_path (outside webroot) and key_passphrase in config.inc.php to enable auto-signing.'];
        }
        $identity = self::checkIdentity($domain, $selector, $keyRecord);
        if ($identity['problem'] !== '') {
            return ['ready' => false, 'keyName' => $identity['keyName'], 'message' => $identity['problem']];
        }
        return ['ready' => true, 'keyName' => $identity['keyName'],
            'message' => 'Automatic PDF galley signing with sdpp CLI is ready. It signs as ' . $identity['keyName'] . '.'];
    }

    /**
     * Embeds an ML-DSA signature + RFC 3161 timestamp directly into a published PDF galley, as the journal's domain
     * and active selector. The key file must name both before the CLI runs; the CLI must report the same name and
     * the selector's published key record before the galley is replaced.
     *
     * @return array{ok: bool, mode?: string, message: string}
     */
    public static function signPdfInPlace(
        string $pdfPath,
        string $domain,
        string $selector,
        string $keyRecord,
        bool $timestamp = true,
        string $cliFallback = ''
    ): array {
        $status = self::getStatus($domain, $selector, $keyRecord, $cliFallback);
        if (!$status['ready']) {
            return ['ok' => false, 'message' => $status['message']];
        }
        if (!is_file($pdfPath) || !is_readable($pdfPath)) {
            return ['ok' => false, 'message' => 'Galley PDF not found on disk.'];
        }

        $identity = self::checkIdentity($domain, $selector, $keyRecord);
        if ($identity['problem'] !== '') {
            return ['ok' => false, 'message' => $identity['problem']];
        }
        $cleanDomain = $identity['domain'];
        $cleanSelector = $identity['selector'];

        $cli = self::getCliPath($cliFallback);
        $key = self::getKeyPath();
        $tmpOut = $pdfPath . '.sdpp-tmp-' . bin2hex(random_bytes(6));

        $args = [
            $cli, 'sign', $pdfPath,
            '--embed',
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
        $problem = self::resultProblem($decoded, $cleanDomain, $cleanSelector, $identity['txt']);
        if ($problem !== '') {
            @unlink($tmpOut);
            return ['ok' => false, 'message' => $problem];
        }

        if (@rename($tmpOut, $pdfPath)) {
            if ($timestamp && empty($decoded['timestamp']['dns_evidence'])) {
                error_log('[SDPP OJS] No lasting DNSSEC proof added to ' . basename($pdfPath) . '. Check DNSSEC and the timestamp authority.');
            }
            return ['ok' => true, 'mode' => 'embedded', 'message' => 'Signed PDF (embedded) as ' . $cleanSelector . '._sdpp.' . $cleanDomain . '.'];
        }
        @unlink($tmpOut);
        return ['ok' => false, 'message' => 'Could not replace galley PDF with signed copy.'];
    }
}
