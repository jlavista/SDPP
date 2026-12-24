<?php
/**
 * Authenticated WordPress REST endpoints for saving public selectors from the
 * Setup Wizard and storing browser-signed files or .sdpp sidecars.
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class SDPP_REST {
    private const MAX_SIDECAR_BYTES = 1048576; // 1 MiB SDPP limit

    public static function init(): void {
        add_action('rest_api_init', [self::class, 'register_routes']);
    }

    public static function register_routes(): void {
        register_rest_route('sdpp/v1', '/selector', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'save_selector'],
            'permission_callback' => static fn(): bool => current_user_can('manage_options'),
        ]);

        register_rest_route('sdpp/v1', '/selector/(?P<selector>[a-z0-9-]+)', [
            'methods'             => 'DELETE',
            'callback'            => [self::class, 'delete_selector'],
            'permission_callback' => static fn(): bool => current_user_can('manage_options'),
        ]);

        register_rest_route('sdpp/v1', '/attachment/(?P<id>\d+)/signed', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'store_browser_signature'],
            'permission_callback' => static function (WP_REST_Request $request): bool {
                $id = (int) $request->get_param('id');
                return current_user_can('manage_options') && current_user_can('edit_post', $id);
            },
        ]);

        register_rest_route('sdpp/v1', '/attachment/(?P<id>\d+)/sign-cli', [
            'methods'             => 'POST',
            'callback'            => [self::class, 'sign_with_cli'],
            'permission_callback' => static function (WP_REST_Request $request): bool {
                $id = (int) $request->get_param('id');
                return current_user_can('manage_options') && current_user_can('edit_post', $id);
            },
        ]);
    }

    public static function save_selector(WP_REST_Request $request): WP_REST_Response|WP_Error {
        $params = $request->get_json_params();
        if (!is_array($params)) {
            return new WP_Error('sdpp_bad_request', 'Expected JSON body.', ['status' => 400]);
        }

        $domain = SDPP_Validator::normalize_domain((string) ($params['domain'] ?? ''));
        $selector = strtolower(trim((string) ($params['selector'] ?? '')));
        $txt = trim((string) ($params['txt'] ?? ''));
        $pub = trim((string) ($params['pub'] ?? ''));
        $set_active = !isset($params['set_active']) || (bool) $params['set_active'];

        if (!SDPP_Validator::is_valid_domain($domain)) {
            return new WP_Error('sdpp_invalid_domain', 'Enter a valid domain name (for example, example.org).', ['status' => 400]);
        }
        if (!SDPP_Validator::is_valid_selector($selector)) {
            return new WP_Error('sdpp_invalid_selector', 'Use lowercase letters, digits, and hyphens for the selector.', ['status' => 400]);
        }
        if (!SDPP_Validator::is_valid_key_record($txt)) {
            return new WP_Error('sdpp_invalid_txt', 'Key record must start with "v=SDPP1; a=mldsa87|mldsa65; ph=...".', ['status' => 400]);
        }
        if ($pub !== '' && !SDPP_Validator::is_valid_public_key($pub)) {
            return new WP_Error('sdpp_invalid_pub', 'Public key must be a valid Base64 ML-DSA public key.', ['status' => 400]);
        }

        $settings = SDPP_Validator::get_settings();
        $settings['domain'] = $domain;
        if (!is_array($settings['selectors'])) {
            $settings['selectors'] = [];
        }

        $revoking = SDPP_Validator::is_revocation_record($txt);
        $existing = $settings['selectors'][$selector] ?? null;
        if (
            is_array($existing) &&
            !empty($existing['txt']) &&
            !SDPP_Validator::can_update_key_record($existing['txt'], $txt)
        ) {
            return new WP_Error(
                'sdpp_selector_exists',
                'Selector "' . $selector . '" is already published with a different key. Per SDPP rules, choose a new selector name (for example, "' . $selector . '2") to rotate keys instead of replacing an existing selector.',
                ['status' => 409]
            );
        }

        $settings['selectors'][$selector] = [
            'txt'        => $txt,
            'pub'        => $revoking ? '' : $pub,
            'updated_at' => gmdate('c'),
        ];
        if ($revoking || str_contains($txt, '; na=')) {
            if ($settings['active_selector'] === $selector) {
                $settings['active_selector'] = '';
            }
        } elseif ($set_active) {
            $settings['active_selector'] = $selector;
        }

        update_option('sdpp_provenance_settings', $settings, false);

        return new WP_REST_Response([
            'ok'              => true,
            'domain'          => $domain,
            'selector'        => $selector,
            'active_selector' => $settings['active_selector'],
            'https_txt_url'   => home_url('/.well-known/sdpp/' . $selector . '.txt'),
            'https_pub_url'   => $pub !== '' ? home_url('/.well-known/sdpp/' . $selector . '.pub') : '',
        ], 200);
    }

    public static function delete_selector(WP_REST_Request $request): WP_REST_Response|WP_Error {
        $selector = strtolower(trim((string) $request->get_param('selector')));
        if (!SDPP_Validator::is_valid_selector($selector)) {
            return new WP_Error('sdpp_invalid_selector', 'Invalid selector.', ['status' => 400]);
        }
        $settings = SDPP_Validator::get_settings();
        if (isset($settings['selectors'][$selector])) {
            unset($settings['selectors'][$selector]);
            if ($settings['active_selector'] === $selector) {
                $settings['active_selector'] = '';
            }
            update_option('sdpp_provenance_settings', $settings, false);
        }
        return new WP_REST_Response(['ok' => true], 200);
    }

    /**
     * Stores a file signed locally in the editor's browser (either an embedded signed copy
     * or a detached .sdpp sidecar). Private keys never touch the server.
     */
    public static function store_browser_signature(WP_REST_Request $request): WP_REST_Response|WP_Error {
        $attachment_id = (int) $request->get_param('id');
        if ('attachment' !== get_post_type($attachment_id)) {
            return new WP_Error('sdpp_not_found', 'Attachment not found.', ['status' => 404]);
        }

        $file = get_attached_file($attachment_id);
        if (!is_string($file) || !is_file($file)) {
            return new WP_Error('sdpp_missing_file', 'Attachment file missing on disk.', ['status' => 404]);
        }

        $uploads = wp_upload_dir();
        $real_base = realpath((string) $uploads['basedir']);
        $real_file = realpath($file);
        if (
            !is_string($real_base) ||
            !is_string($real_file) ||
            !str_starts_with($real_file, rtrim($real_base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)
        ) {
            return new WP_Error('sdpp_invalid_path', 'Attachment path is outside uploads directory.', ['status' => 403]);
        }

        $mode = sanitize_key((string) $request->get_param('mode'));
        $domain = SDPP_Validator::normalize_domain((string) $request->get_param('domain'));
        $selector = strtolower(trim((string) $request->get_param('selector')));
        if (!in_array($mode, ['embedded', 'detached'], true)) {
            return new WP_Error('sdpp_invalid_mode', 'Mode must be embedded or detached.', ['status' => 400]);
        }
        if (!SDPP_Validator::is_valid_domain($domain) || !SDPP_Validator::is_valid_selector($selector)) {
            return new WP_Error('sdpp_invalid_identity', 'Invalid domain or selector.', ['status' => 400]);
        }

        // Enforce the signing rule independently of the browser: the signature names this site's domain and active
        // selector, whose published key record can sign (not revoked, no retirement cutoff).
        $settings = SDPP_Validator::get_settings();
        $configured_domain = SDPP_Validator::normalize_domain((string) ($settings['domain'] ?? ''));
        $active_selector = strtolower(trim((string) ($settings['active_selector'] ?? '')));
        $selectors = is_array($settings['selectors'] ?? null) ? $settings['selectors'] : [];
        $selector_entry = isset($selectors[$selector]) && is_array($selectors[$selector]) ? $selectors[$selector] : null;
        $expected_txt = is_array($selector_entry) ? trim((string) ($selector_entry['txt'] ?? '')) : '';
        $site = $active_selector . '._sdpp.' . $configured_domain;
        if ($configured_domain === '' || $active_selector === '') {
            return new WP_Error('sdpp_identity_mismatch', 'This site has no active key to sign with. Nothing was saved.', ['status' => 400]);
        }
        if ($domain !== $configured_domain || $selector !== $active_selector) {
            return new WP_Error('sdpp_identity_mismatch', 'The key signs as ' . $selector . '._sdpp.' . $domain
                . ', but this site signs as ' . $site . '. Nothing was saved.', ['status' => 400]);
        }
        if (!SDPP_Validator::is_active_key_record($expected_txt)) {
            return new WP_Error('sdpp_identity_mismatch', $site . ' has no active key record (missing, revoked or retired). Nothing was saved.',
                ['status' => 400]);
        }

        if ($mode === 'detached') {
            $sidecar = (string) $request->get_param('sidecar');
            if ($sidecar === '' || strlen($sidecar) > self::MAX_SIDECAR_BYTES || !str_starts_with($sidecar, 'v=1; ')) {
                return new WP_Error('sdpp_invalid_sidecar', 'Invalid SDPP sidecar content.', ['status' => 400]);
            }
            $check = SDPP_Validator::validate_detached_sidecar($sidecar, $real_file, $domain, $selector, $expected_txt);
            if (!$check['ok']) {
                return new WP_Error('sdpp_sidecar_verification_failed', $check['message'], ['status' => 400]);
            }
            $sidecar_path = $real_file . '.sdpp';
            $tmp_sidecar = $sidecar_path . '.tmp-' . wp_generate_password(8, false, false);
            if (false === file_put_contents($tmp_sidecar, $sidecar, LOCK_EX) || !@rename($tmp_sidecar, $sidecar_path)) {
                @unlink($tmp_sidecar);
                return new WP_Error('sdpp_write_failed', 'Could not write .sdpp sidecar file.', ['status' => 500]);
            }
            $sidecar_url = SDPP_Signer::sidecar_url_for_attachment($attachment_id);
            SDPP_Signer::record_meta($attachment_id, $domain, $selector, 'detached', $sidecar_url);
            return new WP_REST_Response([
                'ok'          => true,
                'mode'        => 'detached',
                'sidecar_url' => $sidecar_url,
                'verify_url'  => 'https://sdpp.net/verify-file.html',
            ], 200);
        }

        $files = $request->get_file_params();
        if (
            empty($files['signed_file']) ||
            !is_array($files['signed_file']) ||
            empty($files['signed_file']['tmp_name']) ||
            (int) ($files['signed_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK
        ) {
            return new WP_Error('sdpp_missing_upload', 'Expected multipart signed_file upload.', ['status' => 400]);
        }
        $tmp = (string) $files['signed_file']['tmp_name'];
        if (!is_uploaded_file($tmp)) {
            return new WP_Error('sdpp_invalid_upload', 'Invalid upload.', ['status' => 400]);
        }

        $check = SDPP_Validator::validate_embedded_upload($real_file, $tmp, $domain, $selector, $expected_txt);
        if (!$check['ok']) {
            return new WP_Error('sdpp_embedded_verification_failed', $check['message'], ['status' => 400]);
        }

        $staged = $real_file . '.sdpp-stage-' . wp_generate_password(8, false, false);
        if (!@copy($tmp, $staged) || !@rename($staged, $real_file)) {
            @unlink($staged);
            return new WP_Error('sdpp_write_failed', 'Could not save signed file.', ['status' => 500]);
        }
        SDPP_Signer::record_meta($attachment_id, $domain, $selector, 'embedded', '');
        return new WP_REST_Response([
            'ok'         => true,
            'mode'       => 'embedded',
            'file_url'   => wp_get_attachment_url($attachment_id),
            'verify_url' => 'https://sdpp.net/verify-file.html',
        ], 200);
    }

    public static function sign_with_cli(WP_REST_Request $request): WP_REST_Response|WP_Error {
        $attachment_id = (int) $request->get_param('id');
        if ('attachment' !== get_post_type($attachment_id)) {
            return new WP_Error('sdpp_not_found', 'Attachment not found.', ['status' => 404]);
        }
        $result = SDPP_Signer::sign_attachment_with_cli($attachment_id);
        return new WP_REST_Response($result, $result['ok'] ? 200 : 400);
    }
}
