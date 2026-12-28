<?php
/**
 * Optional server-side Media Library auto-signing via the standalone `sdpp` CLI.
 *
 * Security model: private key path and passphrase are NEVER stored in the WordPress
 * database. Configure them in wp-config.php or environment variables:
 *   define('SDPP_KEY_PATH', '/path/outside/webroot/press1.pem');
 *   define('SDPP_KEY_PASSPHRASE', 'your-passphrase');
 *   define('SDPP_CLI_PATH', '/usr/local/bin/sdpp');
 *
 * The key file's SDPP-Domain and SDPP-Selector lines name what it signs as. Signing fails
 * closed unless they name this site's domain and active selector, whose published key record
 * the CLI's result must also match.
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class SDPP_Signer {
    public static function init(): void {
        add_filter('upload_mimes', [self::class, 'allow_sdpp_mime']);
        add_filter('wp_generate_attachment_metadata', [self::class, 'maybe_auto_sign_attachment'], 99, 2);
    }

    /**
     * Allow .sdpp detached signature files in the WordPress Media Library.
     *
     * @param array<string, string> $mimes
     * @return array<string, string>
     */
    public static function allow_sdpp_mime(array $mimes): array {
        $mimes['sdpp'] = 'text/plain';
        return $mimes;
    }

    public static function get_cli_path(): string {
        if (defined('SDPP_CLI_PATH') && is_string(SDPP_CLI_PATH) && SDPP_CLI_PATH !== '') {
            return SDPP_CLI_PATH;
        }
        $env = getenv('SDPP_CLI_PATH');
        if (is_string($env) && $env !== '') {
            return $env;
        }
        $settings = SDPP_Validator::get_settings();
        return is_string($settings['cli_path']) ? trim($settings['cli_path']) : '';
    }

    public static function get_key_path(): string {
        if (defined('SDPP_KEY_PATH') && is_string(SDPP_KEY_PATH) && SDPP_KEY_PATH !== '') {
            return SDPP_KEY_PATH;
        }
        $env = getenv('SDPP_KEY_PATH');
        return is_string($env) ? $env : '';
    }

    private static function get_key_passphrase(): string {
        if (defined('SDPP_KEY_PASSPHRASE') && is_string(SDPP_KEY_PASSPHRASE)) {
            return SDPP_KEY_PASSPHRASE;
        }
        $env = getenv('SDPP_KEY_PASSPHRASE');
        return is_string($env) ? $env : '';
    }

    /**
     * Reads the domain and selector the key file at SDPP_KEY_PATH signs as, without its passphrase.
     *
     * @return array{domain: string, selector: string, encrypted: bool}|null Null when the file has no valid label.
     */
    public static function key_label(): ?array {
        $path = self::get_key_path();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return null;
        }
        $bytes = @file_get_contents($path, false, null, 0, SDPP_Validator::MAX_KEY_FILE + 1);
        return is_string($bytes) ? SDPP_Validator::parse_key_file_label($bytes) : null;
    }

    /**
     * Compares the label of the key file at SDPP_KEY_PATH with this site's domain and active selector, whose published
     * key record must be able to sign. Problem is empty when the key may sign.
     *
     * @param array<string, mixed> $settings
     * @return array{domain: string, selector: string, txt: string, key_name: string, problem: string}
     */
    public static function check_identity(array $settings): array {
        $domain = SDPP_Validator::normalize_domain((string) ($settings['domain'] ?? ''));
        $selector = strtolower(trim((string) ($settings['active_selector'] ?? '')));
        $selectors = is_array($settings['selectors'] ?? null) ? $settings['selectors'] : [];
        $txt = SdppPublication::dns($selectors, $domain, $selector);
        $label = self::key_label();
        $site = $selector . '._sdpp.' . $domain;
        $identity = ['domain' => $domain, 'selector' => $selector, 'txt' => $txt,
            'key_name' => $label === null ? '' : $label['selector'] . '._sdpp.' . $label['domain'], 'problem' => ''];
        if (!SDPP_Validator::is_valid_domain($domain) || !SDPP_Validator::is_valid_selector($selector)) {
            $identity['problem'] = 'Configure a valid domain and selector first.';
        } elseif (!SDPP_Validator::is_active_key_record($txt)) {
            $identity['problem'] = $site . ' has no active key record. Choose a published signing key without a retirement cutoff.';
        } elseif ($label === null) {
            $identity['problem'] = 'The key file at SDPP_KEY_PATH must begin with the lines "SDPP-Domain: ' . $domain
                . '" and "SDPP-Selector: ' . $selector . '", then an empty line and one PEM private key. Nothing is signed until it does.';
        } elseif ($label['domain'] !== $domain || $label['selector'] !== $selector) {
            $identity['problem'] = 'The key file at SDPP_KEY_PATH signs as ' . $identity['key_name'] . ', but this site signs as '
                . $site . '. Nothing is signed until they match.';
        }
        return $identity;
    }

    /**
     * Checks that the sdpp CLI signed as the configured identity with the published key, before any file is replaced.
     *
     * @param mixed $result Decoded `sdpp sign --json` output.
     */
    public static function result_problem($result, string $domain, string $selector, string $txt): string {
        if (!is_array($result) || !in_array($result['mode'] ?? null, ['embedded', 'detached'], true)) {
            return 'Unexpected sdpp CLI JSON response; refusing to overwrite attachment.';
        }
        if (($result['domain'] ?? null) !== $domain || ($result['selector'] ?? null) !== $selector || ($result['dns_txt'] ?? null) !== $txt) {
            return 'The sdpp CLI did not sign as ' . $selector . '._sdpp.' . $domain . ' with its published key; the attachment was left unchanged.';
        }
        return '';
    }

    /**
     * Checks whether unattended CLI auto-signing is ready on this host, and whether the key file at SDPP_KEY_PATH signs
     * as this site's active key. The key's name comes from its label; its passphrase is not used.
     *
     * @return array{ready: bool, cli_ok: bool, key_ok: bool, proc_ok: bool, key_name: string, message: string}
     */
    public static function cli_status(): array {
        $proc_ok = function_exists('proc_open') && !in_array('proc_open', array_map('trim', explode(',', (string) ini_get('disable_functions'))), true);
        $cli = self::get_cli_path();
        $cli_ok = $cli !== '' && is_file($cli) && is_executable($cli);
        $key = self::get_key_path();
        $key_ok = $key !== '' && is_file($key) && is_readable($key);

        if (!$proc_ok) {
            return ['ready' => false, 'cli_ok' => $cli_ok, 'key_ok' => $key_ok, 'proc_ok' => false, 'key_name' => '',
                'message' => 'This host disables proc_open(). Use zero-install browser signing right inside WP Admin instead.'];
        }
        if (!$cli_ok) {
            return ['ready' => false, 'cli_ok' => false, 'key_ok' => $key_ok, 'proc_ok' => true, 'key_name' => '',
                'message' => 'Optional: install the standalone sdpp binary and set SDPP_CLI_PATH for automatic background signing.'];
        }
        if (!$key_ok) {
            return ['ready' => false, 'cli_ok' => true, 'key_ok' => false, 'proc_ok' => true, 'key_name' => '',
                'message' => 'sdpp CLI found. Define SDPP_KEY_PATH (outside webroot) and SDPP_KEY_PASSPHRASE in wp-config.php to enable auto-signing.'];
        }
        $identity = self::check_identity(SDPP_Validator::get_settings());
        if ($identity['problem'] !== '') {
            return ['ready' => false, 'cli_ok' => true, 'key_ok' => true, 'proc_ok' => true, 'key_name' => $identity['key_name'],
                'message' => $identity['problem']];
        }
        return ['ready' => true, 'cli_ok' => true, 'key_ok' => true, 'proc_ok' => true, 'key_name' => $identity['key_name'],
            'message' => 'Server-side sdpp CLI auto-signing is ready. It signs as ' . $identity['key_name'] . '.'];
    }

    /**
     * Auto-signs newly uploaded media attachments after WordPress finishes thumbnail generation.
     *
     * @param array<string, mixed> $metadata
     * @return array<string, mixed>
     */
    public static function maybe_auto_sign_attachment(array $metadata, int $attachment_id): array {
        $settings = SDPP_Validator::get_settings();
        if (empty($settings['auto_sign']) || !current_user_can('manage_options')
            || !current_user_can('edit_post', $attachment_id)
            || (int) get_post_field('post_author', $attachment_id) !== get_current_user_id()
            || !apply_filters('sdpp_approved_for_signing', false, $attachment_id)) {
            return $metadata;
        }
        $file = get_attached_file($attachment_id);
        if (!is_string($file) || $file === '' || str_ends_with(strtolower($file), '.sdpp')) {
            return $metadata;
        }
        $status = self::cli_status();
        if (!$status['ready']) {
            return $metadata;
        }
        $result = self::sign_attachment_with_cli($attachment_id);
        if (!$result['ok']) {
            error_log('[SDPP] ' . basename($file) . ' was not signed: ' . $result['message']);
        }
        return $metadata;
    }

    /**
     * Runs the standalone `sdpp` binary safely via proc_open() argv array (no shell interpolation). The key file names
     * the domain and selector it signs as: it must be this site's active key before the CLI runs, and the CLI must
     * report the same name and published key record before the attachment or its sidecar is replaced.
     *
     * @return array{ok: bool, mode?: string, sidecar_url?: string, message: string}
     */
    public static function sign_attachment_with_cli(int $attachment_id): array {
        $status = self::cli_status();
        if (!$status['ready']) {
            return ['ok' => false, 'message' => $status['message']];
        }
        $file = get_attached_file($attachment_id);
        if (!is_string($file) || !is_file($file) || !is_readable($file)) {
            return ['ok' => false, 'message' => 'Attachment file could not be read on disk.'];
        }

        $settings = SDPP_Validator::get_settings();
        $identity = self::check_identity($settings);
        if ($identity['problem'] !== '') {
            return ['ok' => false, 'message' => $identity['problem']];
        }
        $domain = $identity['domain'];
        $selector = $identity['selector'];
        $cli = self::get_cli_path();
        $key = self::get_key_path();
        $passphrase = self::get_key_passphrase();
        $want_embed = !empty($settings['embed']);
        $want_ts = !empty($settings['timestamp']);

        $tmp_out = $file . '.sdpp-tmp-' . wp_generate_password(8, false, false);
        $sidecar = $file . '.sdpp';

        $args = [
            $cli,
            'sign',
            $file,
            '--key',
            $key,
            '--passphrase-env',
            'SDPP_KEY_PASSPHRASE',
            '--out',
            $tmp_out,
            '--json',
        ];
        if ($want_embed) {
            $args[] = '--embed';
        }
        if (!$want_ts) {
            $args[] = '--no-timestamp';
        }

        $env = $_ENV;
        $env['SDPP_KEY_PASSPHRASE'] = $passphrase;

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = @proc_open($args, $descriptors, $pipes, dirname($file), $env);
        if (!is_resource($proc)) {
            return ['ok' => false, 'message' => 'Failed to start sdpp CLI process.'];
        }
        fclose($pipes[0]);
        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);

        if ($code !== 0 || !is_file($tmp_out)) {
            if (is_file($tmp_out)) {
                @unlink($tmp_out);
            }
            return ['ok' => false, 'message' => trim($stderr ?: $stdout) ?: 'sdpp signing failed.'];
        }

        $decoded = json_decode($stdout, true);
        $problem = self::result_problem($decoded, $domain, $selector, $identity['txt']);
        if ($problem !== '') {
            @unlink($tmp_out);
            return ['ok' => false, 'message' => $problem];
        }
        $actual_mode = (string) $decoded['mode'];
        $name = $selector . '._sdpp.' . $domain;

        $warning = '';
        if ($want_ts && empty($decoded['timestamp']['dns_evidence'])) {
            $warning = ' No lasting DNSSEC proof added. Check DNSSEC and the timestamp authority.';
            error_log('[SDPP] ' . basename($file) . ':' . $warning);
        }
        if ($actual_mode === 'embedded') {
            if (!@rename($tmp_out, $file)) {
                @unlink($tmp_out);
                return ['ok' => false, 'message' => 'Signed file could not replace the attachment on disk.'];
            }
            self::record_meta($attachment_id, $domain, $selector, 'embedded', '');
            return ['ok' => true, 'mode' => 'embedded', 'message' => 'Signed (embedded) as ' . $name . '.' . $warning];
        }

        // Detached signature (either requested or automatic fallback for an unsupported format):
        // move into <file>.sdpp without ever modifying the original attachment.
        if (!@rename($tmp_out, $sidecar)) {
            @unlink($tmp_out);
            return ['ok' => false, 'message' => 'Could not write .sdpp sidecar file on disk.'];
        }
        $sidecar_url = self::sidecar_url_for_attachment($attachment_id);
        self::record_meta($attachment_id, $domain, $selector, 'detached', $sidecar_url);
        return ['ok' => true, 'mode' => 'detached', 'sidecar_url' => $sidecar_url, 'message' => 'Signed (.sdpp sidecar) as ' . $name . '.' . $warning];
    }

    public static function sidecar_url_for_attachment(int $attachment_id): string {
        $url = wp_get_attachment_url($attachment_id);
        return is_string($url) && $url !== '' ? $url . '.sdpp' : '';
    }

    public static function record_meta(int $attachment_id, string $domain, string $selector, string $mode, string $sidecar_url): void {
        update_post_meta($attachment_id, '_sdpp_signed', '1');
        update_post_meta($attachment_id, '_sdpp_domain', $domain);
        update_post_meta($attachment_id, '_sdpp_selector', $selector);
        update_post_meta($attachment_id, '_sdpp_mode', $mode);
        update_post_meta($attachment_id, '_sdpp_signed_at', gmdate('c'));
        if ($sidecar_url !== '') {
            update_post_meta($attachment_id, '_sdpp_sidecar_url', esc_url_raw($sidecar_url));
        } else {
            delete_post_meta($attachment_id, '_sdpp_sidecar_url');
        }
    }
}
