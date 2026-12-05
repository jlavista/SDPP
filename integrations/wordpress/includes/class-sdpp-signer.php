<?php
/**
 * Optional server-side Media Library auto-signing via the standalone `sdpp` CLI.
 *
 * Security model: private key path and passphrase are NEVER stored in the WordPress
 * database. Configure them in wp-config.php or environment variables:
 *   define('SDPP_KEY_PATH', '/path/outside/webroot/press1.pem');
 *   define('SDPP_KEY_PASSPHRASE', 'your-passphrase');
 *   define('SDPP_CLI_PATH', '/usr/local/bin/sdpp');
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
     * Checks whether unattended CLI auto-signing is ready on this host.
     *
     * @return array{ready: bool, cli_ok: bool, key_ok: bool, proc_ok: bool, message: string}
     */
    public static function cli_status(): array {
        $proc_ok = function_exists('proc_open') && !in_array('proc_open', array_map('trim', explode(',', (string) ini_get('disable_functions'))), true);
        $cli = self::get_cli_path();
        $cli_ok = $cli !== '' && is_file($cli) && is_executable($cli);
        $key = self::get_key_path();
        $key_ok = $key !== '' && is_file($key) && is_readable($key);

        if (!$proc_ok) {
            return ['ready' => false, 'cli_ok' => $cli_ok, 'key_ok' => $key_ok, 'proc_ok' => false,
                'message' => 'This host disables proc_open(). Use zero-install browser signing right inside WP Admin instead.'];
        }
        if (!$cli_ok) {
            return ['ready' => false, 'cli_ok' => false, 'key_ok' => $key_ok, 'proc_ok' => true,
                'message' => 'Optional: install the standalone sdpp binary and set SDPP_CLI_PATH for automatic background signing.'];
        }
        if (!$key_ok) {
            return ['ready' => false, 'cli_ok' => true, 'key_ok' => false, 'proc_ok' => true,
                'message' => 'sdpp CLI found. Define SDPP_KEY_PATH (outside webroot) and SDPP_KEY_PASSPHRASE in wp-config.php to enable auto-signing.'];
        }
        return ['ready' => true, 'cli_ok' => true, 'key_ok' => true, 'proc_ok' => true,
            'message' => 'Server-side sdpp CLI auto-signing is ready.'];
    }

    /**
     * Auto-signs newly uploaded media attachments after WordPress finishes thumbnail generation.
     *
     * @param array<string, mixed> $metadata
     * @return array<string, mixed>
     */
    public static function maybe_auto_sign_attachment(array $metadata, int $attachment_id): array {
        $settings = SDPP_Validator::get_settings();
        if (empty($settings['auto_sign'])) {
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
        self::sign_attachment_with_cli($attachment_id);
        return $metadata;
    }

    /**
     * Runs the standalone `sdpp` binary safely via proc_open() argv array (no shell interpolation).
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
        $domain = SDPP_Validator::normalize_domain((string) $settings['domain']);
        $selector = strtolower(trim((string) $settings['active_selector']));
        if (!SDPP_Validator::is_valid_domain($domain) || !SDPP_Validator::is_valid_selector($selector)) {
            return ['ok' => false, 'message' => 'Configure a valid domain and selector first.'];
        }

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
            '--domain',
            $domain,
            '--selector',
            $selector,
            '--key',
            $key,
            '--passphrase-env',
            'SDPP_KEY_PASSPHRASE',
        ];
        if ($want_embed) {
            $args[] = '--embed';
            $args[] = '--output';
            $args[] = $tmp_out;
        } else {
            $args[] = '--output';
            $args[] = $sidecar;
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

        if ($code === 0 && $want_embed && is_file($tmp_out)) {
            if (!@rename($tmp_out, $file)) {
                @unlink($tmp_out);
                return ['ok' => false, 'message' => 'Signed file could not replace the attachment on disk.'];
            }
            self::record_meta($attachment_id, $domain, $selector, 'embedded', '');
            return ['ok' => true, 'mode' => 'embedded', 'message' => trim($stdout) ?: 'Signed (embedded).'];
        }

        if (is_file($tmp_out)) {
            @unlink($tmp_out);
        }

        // If embedding wasn't supported for this format, fall back cleanly to a .sdpp detached sidecar.
        if ($want_embed) {
            $fallback_args = [
                $cli, 'sign', $file,
                '--domain', $domain,
                '--selector', $selector,
                '--key', $key,
                '--passphrase-env', 'SDPP_KEY_PASSPHRASE',
                '--output', $sidecar,
            ];
            if (!$want_ts) {
                $fallback_args[] = '--no-timestamp';
            }
            $proc2 = @proc_open($fallback_args, $descriptors, $pipes2, dirname($file), $env);
            if (is_resource($proc2)) {
                fclose($pipes2[0]);
                $stdout2 = (string) stream_get_contents($pipes2[1]);
                $stderr2 = (string) stream_get_contents($pipes2[2]);
                fclose($pipes2[1]);
                fclose($pipes2[2]);
                $code2 = proc_close($proc2);
                if ($code2 === 0 && is_file($sidecar)) {
                    $sidecar_url = self::sidecar_url_for_attachment($attachment_id);
                    self::record_meta($attachment_id, $domain, $selector, 'detached', $sidecar_url);
                    return ['ok' => true, 'mode' => 'detached', 'sidecar_url' => $sidecar_url,
                        'message' => trim($stdout2) ?: 'Signed (.sdpp sidecar).'];
                }
                return ['ok' => false, 'message' => trim($stderr2 ?: $stderr) ?: 'sdpp signing failed.'];
            }
        }

        if ($code === 0 && is_file($sidecar)) {
            $sidecar_url = self::sidecar_url_for_attachment($attachment_id);
            self::record_meta($attachment_id, $domain, $selector, 'detached', $sidecar_url);
            return ['ok' => true, 'mode' => 'detached', 'sidecar_url' => $sidecar_url,
                'message' => trim($stdout) ?: 'Signed (.sdpp sidecar).'];
        }

        return ['ok' => false, 'message' => trim($stderr ?: $stdout) ?: 'sdpp signing failed.'];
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
