<?php
/**
 * Uninstall cleanup for SDPP Provenance.
 */

declare(strict_types=1);

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

delete_option('sdpp_provenance_settings');
