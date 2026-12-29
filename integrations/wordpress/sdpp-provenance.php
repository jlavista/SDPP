<?php
/**
 * Plugin Name:       SDPP Provenance
 * Plugin URI:        https://sdpp.net/integrations.html
 * Description:       Publish post-quantum SDPP domain keys at /.well-known/sdpp/ and sign uploaded WordPress media and PDFs with ML-DSA.
 * Version:           0.4.0-preview.10
 * Requires at least: 6.0
 * Requires PHP:      8.0
 * Author:            SDPP Project
 * Author URI:        https://sdpp.net
 * License:           BSD-3-Clause
 * License URI:       https://opensource.org/licenses/BSD-3-Clause
 * Text Domain:       sdpp-provenance
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

define('SDPP_PROVENANCE_VERSION', '0.4.0-preview.10');
define('SDPP_PROVENANCE_FILE', __FILE__);
define('SDPP_PROVENANCE_DIR', plugin_dir_path(__FILE__));
define('SDPP_PROVENANCE_URL', plugin_dir_url(__FILE__));

require_once SDPP_PROVENANCE_DIR . 'includes/class-sdpp-validator.php';
require_once SDPP_PROVENANCE_DIR . 'includes/class-sdpp-well-known.php';
require_once SDPP_PROVENANCE_DIR . 'includes/class-sdpp-signer.php';
require_once SDPP_PROVENANCE_DIR . 'includes/class-sdpp-rest.php';
require_once SDPP_PROVENANCE_DIR . 'includes/class-sdpp-admin.php';

/**
 * Plugin activation: seed default domain option and flush rewrite rules so /.well-known/sdpp/ works immediately.
 */
function sdpp_provenance_activate(): void {
    $host = wp_parse_url(home_url(), PHP_URL_HOST);
    $defaults = [
        'domain'          => is_string($host) ? SDPP_Validator::normalize_domain($host) : '',
        'active_selector' => 'press1',
        'selectors'       => [],
        'auto_sign'       => false,
        'embed'           => true,
        'timestamp'       => true,
        'cli_path'        => '',
    ];
    if (false === get_option('sdpp_provenance_settings', false)) {
        add_option('sdpp_provenance_settings', $defaults, '', false);
    }
    SDPP_Well_Known::register_rewrite_rules();
    flush_rewrite_rules();
}
register_activation_hook(__FILE__, 'sdpp_provenance_activate');

/**
 * Plugin deactivation: clean up rewrite rules (preserves settings in case of temporary deactivation).
 */
function sdpp_provenance_deactivate(): void {
    flush_rewrite_rules();
}
register_deactivation_hook(__FILE__, 'sdpp_provenance_deactivate');

/**
 * Boot all SDPP Provenance components.
 */
function sdpp_provenance_init(): void {
    SDPP_Well_Known::init();
    SDPP_Signer::init();
    SDPP_REST::init();
    SDPP_Admin::init();
}
add_action('plugins_loaded', 'sdpp_provenance_init');
