<?php

/**
 * @file plugins/generic/sdpp/SdppWellKnownHandler.php
 * Serves /.well-known/sdpp/<hash-stem>.txt and /.well-known/sdpp/<hash-stem>.pub
 * with exact Content-Type: text/plain and CORS headers.
 */

declare(strict_types=1);

final class SdppWellKnownHandler {
    public static function serve(SdppPlugin $plugin, int $contextId, string $stem, string $ext): void {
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

        $host = strtolower(preg_replace('/:\d+$/D', '', (string) ($_SERVER['HTTP_HOST'] ?? '')) ?? '');
        try {
            $entries = $plugin->domainEntries($host, $contextId);
            $body = SdppPublication::body($entries, $host, $stem, $ext);
        } catch (InvalidArgumentException $e) {
            $body = null;
        }
        if ($body === null) {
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
            echo $body;
        }
        exit;
    }
}
