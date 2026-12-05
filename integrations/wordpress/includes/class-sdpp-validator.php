<?php
/**
 * Input validation helpers matching draft-lavista-sdpp-00 ABNF rules.
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class SDPP_Validator {
    private const SELECTOR_REGEX   = '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/';
    private const KEY_RECORD_REGEX = '/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|[A-Za-z0-9+\/]{86}==)$/';
    private const BASE64_REGEX     = '/^[A-Za-z0-9+\/]+={0,2}$/';

    public static function normalize_domain(string $domain): string {
        $d = strtolower(trim($domain));
        $d = preg_replace('/^https?:\/\//', '', $d) ?? $d;
        $d = preg_replace('/\/.*$/', '', $d) ?? $d;
        return rtrim($d, '.');
    }

    public static function is_valid_domain(string $domain): bool {
        $d = self::normalize_domain($domain);
        if ($d === '' || strlen($d) > 253 || !str_contains($d, '.')) {
            return false;
        }
        $labels = explode('.', $d);
        foreach ($labels as $label) {
            if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $label)) {
                return false;
            }
        }
        return true;
    }

    public static function is_valid_selector(string $selector): bool {
        return (bool) preg_match(self::SELECTOR_REGEX, $selector);
    }

    public static function is_valid_key_record(string $line): bool {
        return (bool) preg_match(self::KEY_RECORD_REGEX, trim($line));
    }

    public static function is_valid_public_key(string $pub): bool {
        $trimmed = trim($pub);
        $len = strlen($trimmed);
        return $len >= 2500 && $len <= 4096 && (bool) preg_match(self::BASE64_REGEX, $trimmed);
    }

    /**
     * Returns plugin settings merged with safe defaults.
     *
     * @return array<string, mixed>
     */
    public static function get_settings(): array {
        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        $defaults = [
            'domain'          => is_string($host) ? self::normalize_domain($host) : '',
            'active_selector' => 'press1',
            'selectors'       => [],
            'auto_sign'       => false,
            'embed'           => true,
            'timestamp'       => true,
            'cli_path'        => '',
        ];
        $saved = get_option('sdpp_provenance_settings', []);
        if (!is_array($saved)) {
            $saved = [];
        }
        return array_merge($defaults, $saved);
    }
}
