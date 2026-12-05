<?php
/**
 * Serves /.well-known/sdpp/<selector>.txt and /.well-known/sdpp/<selector>.pub
 * directly from WordPress with exact SDPP headers (text/plain + CORS).
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class SDPP_Well_Known {
    public static function init(): void {
        add_action('init', [self::class, 'register_rewrite_rules']);
        add_filter('query_vars', [self::class, 'register_query_vars']);
        // Early interception works even before rewrite flush or on Plain permalink structures.
        add_action('parse_request', [self::class, 'maybe_serve_from_uri'], 0);
        add_action('template_redirect', [self::class, 'maybe_serve_from_query'], 0);
    }

    public static function register_rewrite_rules(): void {
        add_rewrite_rule(
            '^\.well-known/sdpp/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.(txt|pub)$',
            'index.php?sdpp_selector=$matches[1]&sdpp_ext=$matches[2]',
            'top'
        );
    }

    /**
     * @param array<int, string> $vars
     * @return array<int, string>
     */
    public static function register_query_vars(array $vars): array {
        $vars[] = 'sdpp_selector';
        $vars[] = 'sdpp_ext';
        return $vars;
    }

    public static function maybe_serve_from_uri(): void {
        $raw_uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
        $path = wp_parse_url($raw_uri, PHP_URL_PATH);
        if (!is_string($path)) {
            return;
        }
        $home_path = (string) wp_parse_url(home_url('/'), PHP_URL_PATH);
        if ($home_path !== '' && $home_path !== '/' && str_starts_with($path, $home_path)) {
            $path = '/' . ltrim(substr($path, strlen($home_path)), '/');
        }
        if (!str_starts_with($path, '/.well-known/sdpp/')) {
            return;
        }
        $tail = substr($path, strlen('/.well-known/sdpp/'));
        if (!preg_match('/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.(txt|pub)$/', $tail, $m)) {
            self::send_plain(404, "Not Found\n");
        }
        self::serve_selector($m[1], $m[2]);
    }

    public static function maybe_serve_from_query(): void {
        $selector = get_query_var('sdpp_selector');
        $ext = get_query_var('sdpp_ext');
        if (!is_string($selector) || $selector === '' || !is_string($ext) || $ext === '') {
            return;
        }
        self::serve_selector($selector, $ext);
    }

    private static function serve_selector(string $selector, string $ext): void {
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
        if ($method === 'OPTIONS') {
            self::send_headers(204, false);
            exit;
        }
        if ($method !== 'GET' && $method !== 'HEAD') {
            header('Allow: GET, HEAD, OPTIONS');
            self::send_plain(405, "Method Not Allowed\n", false);
        }

        if (!SDPP_Validator::is_valid_selector($selector) || !in_array($ext, ['txt', 'pub'], true)) {
            self::send_plain(404, "Not Found\n", false);
        }

        $settings = SDPP_Validator::get_settings();
        $selectors = is_array($settings['selectors']) ? $settings['selectors'] : [];
        if (!isset($selectors[$selector]) || !is_array($selectors[$selector])) {
            self::send_plain(404, "Not Found\n", false);
        }

        $entry = $selectors[$selector];
        $value = $ext === 'txt' ? (string) ($entry['txt'] ?? '') : (string) ($entry['pub'] ?? '');
        $value = trim($value);
        if ($value === '') {
            self::send_plain(404, "Not Found\n", false);
        }
        if ($ext === 'txt' && !SDPP_Validator::is_valid_key_record($value)) {
            self::send_plain(404, "Not Found\n", false);
        }
        if ($ext === 'pub' && !SDPP_Validator::is_valid_public_key($value)) {
            self::send_plain(404, "Not Found\n", false);
        }

        self::send_headers(200, true);
        if ($method === 'GET') {
            // Output raw SDPP line without HTML encoding.
            echo $value . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        }
        exit;
    }

    private static function send_headers(int $status, bool $cacheable): void {
        if (!headers_sent()) {
            status_header($status);
            header('Content-Type: text/plain; charset=utf-8');
            header('Access-Control-Allow-Origin: *');
            header('Access-Control-Allow-Methods: GET, HEAD, OPTIONS');
            header('Access-Control-Max-Age: 86400');
            header('X-Content-Type-Options: nosniff');
            header($cacheable ? 'Cache-Control: public, max-age=300' : 'Cache-Control: no-store');
        }
    }

    private static function send_plain(int $status, string $body, bool $cacheable = false): void {
        self::send_headers($status, $cacheable);
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
        if ($method === 'GET') {
            echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        }
        exit;
    }
}
