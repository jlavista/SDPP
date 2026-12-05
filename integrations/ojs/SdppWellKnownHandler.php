<?php

/**
 * @file plugins/generic/sdpp/SdppWellKnownHandler.php
 * Serves /.well-known/sdpp/<selector>.txt and /.well-known/sdpp/<selector>.pub
 * with exact Content-Type: text/plain and CORS headers.
 */

declare(strict_types=1);

final class SdppWellKnownHandler {
    public static function serve(SdppPlugin $plugin, int $contextId, string $selector, string $ext): void {
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
        header('Content-Type: text/plain; charset=utf-8');
        header('Access-Control-Allow-Origin: *');
        header('Access-Control-Allow-Methods: GET, HEAD, OPTIONS');
        header('Access-Control-Max-Age: 86400');
        header('X-Content-Type-Options: nosniff');

        if ($method === 'OPTIONS') {
            http_response_code(204);
            exit;
        }
        if ($method !== 'GET' && $method !== 'HEAD') {
            header('Allow: GET, HEAD, OPTIONS');
            header('Cache-Control: no-store');
            http_response_code(405);
            exit;
        }

        if (!SdppValidator::isValidSelector($selector) || !in_array($ext, ['txt', 'pub'], true)) {
            header('Cache-Control: no-store');
            http_response_code(404);
            if ($method === 'GET') {
                echo "Not Found\n";
            }
            exit;
        }

        $selectors = $plugin->getSetting($contextId, 'selectors');
        if (!is_array($selectors) || !isset($selectors[$selector]) || !is_array($selectors[$selector])) {
            header('Cache-Control: no-store');
            http_response_code(404);
            if ($method === 'GET') {
                echo "Not Found\n";
            }
            exit;
        }

        $value = trim((string) ($selectors[$selector][$ext] ?? ''));
        $valid = ($ext === 'txt')
            ? SdppValidator::isValidKeyRecord($value)
            : SdppValidator::isValidPublicKey($value);
        if ($value === '' || !$valid) {
            header('Cache-Control: no-store');
            http_response_code(404);
            if ($method === 'GET') {
                echo "Not Found\n";
            }
            exit;
        }

        header('Cache-Control: public, max-age=300');
        http_response_code(200);
        if ($method === 'GET') {
            echo $value . "\n";
        }
        exit;
    }
}
