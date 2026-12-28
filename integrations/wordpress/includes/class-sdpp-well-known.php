<?php
/**
 * Serves /.well-known/sdpp/<hash-stem>.txt and /.well-known/sdpp/<hash-stem>.pub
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
    }

    public static function register_rewrite_rules(): void {
        add_rewrite_rule(
            '^\.well-known/sdpp/([a-z2-7]{4}(?:-[a-z2-7]{4}){4})\.(txt|pub)$',
            'index.php?sdpp_stem=$matches[1]&sdpp_ext=$matches[2]',
            'top'
        );
    }

    /**
     * @param array<int, string> $vars
     * @return array<int, string>
     */
    public static function register_query_vars(array $vars): array {
        $vars[] = 'sdpp_stem';
        $vars[] = 'sdpp_ext';
        return $vars;
    }

    public static function maybe_serve_from_uri(): void {
        $raw_uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
        $path = wp_parse_url($raw_uri, PHP_URL_PATH);
        if (!is_string($path)) {
            return;
        }
        if (!str_starts_with($path, '/.well-known/sdpp/')) {
            return;
        }
        $tail = substr($path, strlen('/.well-known/sdpp/'));
        if (!preg_match('/^([a-z2-7]{4}(?:-[a-z2-7]{4}){4})\.(txt|pub)$/D', $tail, $m)) {
            self::send_plain(404, "Not Found\n");
        }
        self::serve($m[1], $m[2]);
    }

    private static function serve(string $stem, string $ext): void {
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
        if ($method === 'OPTIONS') {
            self::send_headers(204, false);
            exit;
        }
        if ($method !== 'GET' && $method !== 'HEAD') {
            header('Allow: GET, HEAD, OPTIONS');
            self::send_plain(405, "Method Not Allowed\n", false);
        }

        $settings = SDPP_Validator::get_settings();
        $selectors = is_array($settings['selectors']) ? $settings['selectors'] : [];
        $host = strtolower(preg_replace('/:\d+$/D', '', (string) ($_SERVER['HTTP_HOST'] ?? '')) ?? '');
        $value = SdppPublication::body($selectors, $host, $stem, $ext);
        if ($host !== $settings['domain'] || $value === null) {
            self::send_plain(404, "Not Found\n", false);
        }

        self::send_headers(200, true);
        if ($method === 'GET') {
            // Output raw SDPP line without HTML encoding.
            echo $value; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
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
