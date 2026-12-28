<?php
/**
 * WordPress Admin UI (4-step Setup Wizard + Media Signing + Shortcodes).
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class SDPP_Admin {
    public static function init(): void {
        add_action('admin_menu', [self::class, 'add_settings_page']);
        add_action('admin_init', [self::class, 'handle_advanced_form']);
        add_action('admin_enqueue_scripts', [self::class, 'enqueue_assets']);
        add_filter('manage_media_columns', [self::class, 'add_media_column']);
        add_action('manage_media_custom_column', [self::class, 'render_media_column'], 10, 2);
        add_shortcode('sdpp_badge', [self::class, 'shortcode_badge']);
        add_shortcode('sdpp_download', [self::class, 'shortcode_download']);
    }

    public static function add_settings_page(): void {
        add_options_page(
            'SDPP Provenance',
            'SDPP Provenance',
            'manage_options',
            'sdpp-provenance',
            [self::class, 'render_settings_page']
        );
    }

    public static function enqueue_assets(string $hook): void {
        if ($hook !== 'settings_page_sdpp-provenance') {
            return;
        }
        wp_enqueue_style(
            'sdpp-provenance-admin',
            SDPP_PROVENANCE_URL . 'assets/admin.css',
            [],
            SDPP_PROVENANCE_VERSION
        );
        wp_enqueue_script(
            'sdpp-provenance-admin',
            SDPP_PROVENANCE_URL . 'assets/admin.js',
            [],
            SDPP_PROVENANCE_VERSION,
            true
        );

        // Pass non-sensitive configuration and WP REST nonce to the admin wizard.
        $settings = SDPP_Validator::get_settings();
        $selected_id = isset($_GET['attachment_id']) ? absint(wp_unslash($_GET['attachment_id'])) : 0;
        $recent_media = get_posts([
            'post_type'      => 'attachment',
            'post_status'    => 'inherit',
            'posts_per_page' => 40,
            'orderby'        => 'date',
            'order'          => 'DESC',
        ]);
        $media_items = [];
        $seen_ids = [];
        $add_item = static function (WP_Post $item) use (&$media_items, &$seen_ids): void {
            if (isset($seen_ids[$item->ID])) {
                return;
            }
            $url = wp_get_attachment_url($item->ID);
            if (!is_string($url) || str_ends_with(strtolower($url), '.sdpp')) {
                return;
            }
            $seen_ids[$item->ID] = true;
            $media_items[] = [
                'id'       => $item->ID,
                'title'    => $item->post_title ?: basename($url),
                'filename' => basename((string) get_attached_file($item->ID)),
                'url'      => $url,
                'signed'   => get_post_meta($item->ID, '_sdpp_signed', true) === '1',
                'mode'     => (string) get_post_meta($item->ID, '_sdpp_mode', true),
                'selector' => (string) get_post_meta($item->ID, '_sdpp_selector', true),
            ];
        };

        if ($selected_id > 0) {
            $selected_post = get_post($selected_id);
            if ($selected_post instanceof WP_Post && $selected_post->post_type === 'attachment') {
                $add_item($selected_post);
            }
        }
        foreach ($recent_media as $item) {
            if ($item instanceof WP_Post) {
                $add_item($item);
            }
        }

        $active_sel = (string) ($settings['active_selector'] ?? 'press1');
        $active_txt = SdppPublication::dns((array) $settings['selectors'], $settings['domain'], $active_sel);
        $configured = $active_txt !== '' && !SDPP_Validator::is_revocation_record($active_txt);

        wp_localize_script('sdpp-provenance-admin', 'SDPP_ADMIN', [
            'restBase'             => esc_url_raw(rest_url('sdpp/v1')),
            'nonce'                => wp_create_nonce('wp_rest'),
            'browserMod'           => esc_url_raw(SDPP_PROVENANCE_URL . 'assets/sdpp-browser.js'),
            'siteUrl'              => esc_url_raw(home_url('/')),
            'configured'           => $configured,
            'selectedAttachmentId' => $selected_id,
            'settings'             => [
                'domain'          => $settings['domain'],
                'active_selector' => $settings['active_selector'],
                'active_dns'      => $active_txt,
                'selectors'       => $settings['selectors'],
                'embed'           => (bool) $settings['embed'],
            ],
            'media'                => $media_items,
            'cliStatus'            => SDPP_Signer::cli_status(),
        ]);
    }

    public static function handle_advanced_form(): void {
        if (empty($_POST['sdpp_save_advanced']) || !current_user_can('manage_options')) {
            return;
        }
        check_admin_referer('sdpp_save_advanced');
        $settings = SDPP_Validator::get_settings($snapshot);
        $settings['auto_sign'] = !empty($_POST['sdpp_auto_sign']);
        $settings['embed'] = !empty($_POST['sdpp_embed']);
        $settings['timestamp'] = !empty($_POST['sdpp_timestamp']);
        $settings['cli_path'] = sanitize_text_field(wp_unslash((string) ($_POST['sdpp_cli_path'] ?? '')));
        if (!SDPP_Validator::save_settings($snapshot, $settings)) {
            add_settings_error('sdpp_provenance', 'sdpp_save_failed', 'Settings changed or could not be saved. Reload before trying again.');
            return;
        }
        add_settings_error('sdpp_provenance', 'saved', 'Signing automation settings saved.', 'updated');
    }

    public static function render_settings_page(): void {
        if (!current_user_can('manage_options')) {
            return;
        }
        $settings = SDPP_Validator::get_settings();
        $cli = SDPP_Signer::cli_status();
        $active_sel = (string) ($settings['active_selector'] ?? 'press1');
        try {
            $publications = SdppPublication::index((array) $settings['selectors'], $settings['domain']);
        } catch (InvalidArgumentException $e) {
            $publications = [];
            $publication_error = $e->getMessage();
        }
        $active_txt = array_column($publications, 'dns', 's')[$active_sel] ?? '';
        $configured = $active_txt !== '' && !SDPP_Validator::is_revocation_record($active_txt);
        ?>
        <div class="wrap sdpp-wrap">
            <h1>SDPP Provenance</h1>
            <p class="sdpp-lede">Set up post-quantum document signing for <strong><?php echo esc_html((string) $settings['domain']); ?></strong>. WordPress automatically serves your <code>/.well-known/sdpp/</code> files &mdash; no FTP or server edits required.</p>
            <?php settings_errors('sdpp_provenance'); ?>
            <?php if (isset($publication_error)) : ?>
                <div class="notice notice-error"><p><?php echo esc_html($publication_error); ?></p></div>
            <?php endif; ?>

            <?php if ($configured) : ?>
            <div class="notice notice-success inline" style="margin: 12px 0; padding: 10px 14px;">
                <p style="margin:0;">
                    <strong>Active signing identity:</strong>
                    <code><?php echo esc_html($active_sel . '._sdpp.' . $settings['domain']); ?></code>
                    &middot; <a href="#step-3" data-sdpp-jump="3">Check live</a> before signing, or <a href="#step-1" data-sdpp-jump="1">rotate the key</a>.
                </p>
            </div>
            <?php endif; ?>

            <nav class="sdpp-steps" aria-label="Setup steps">
                <button type="button" class="sdpp-step<?php echo $configured ? '' : ' is-active'; ?>" data-step="1"><span>1</span> <?php echo $configured ? 'Rotate / add key' : 'Create key'; ?></button>
                <button type="button" class="sdpp-step" data-step="2"><span>2</span> DNS record</button>
                <button type="button" class="sdpp-step" data-step="3"><span>3</span> Check live</button>
                <button type="button" class="sdpp-step<?php echo $configured ? ' is-active' : ''; ?>" data-step="4"><span>4</span> Sign media</button>
            </nav>

            <!-- Step 1 -->
            <section class="sdpp-card" id="sdpp-step-1"<?php echo $configured ? ' hidden' : ''; ?>>
                <h2>1. <?php echo $configured ? 'Create a new key (key rotation)' : 'Create your domain signing key'; ?></h2>
                <p>Your private key is created right in your browser and downloaded to your computer. WordPress stores only the public key record needed for <code>/.well-known/sdpp/</code>.</p>
                <div class="sdpp-grid">
                    <label>Domain
                        <input type="text" id="sdpp-domain" value="<?php echo esc_attr((string) $settings['domain']); ?>" placeholder="example.org">
                    </label>
                    <label>Passphrase (locks your .pem file)
                        <input type="password" id="sdpp-pass1" minlength="8" autocomplete="new-password" placeholder="At least 8 characters">
                    </label>
                    <label>Repeat passphrase
                        <input type="password" id="sdpp-pass2" minlength="8" autocomplete="new-password" placeholder="Repeat passphrase">
                    </label>
                </div>
                <details class="sdpp-details" id="sdpp-selector-details"<?php echo $configured ? ' open' : ''; ?>>
                    <summary>Key selector name (default: <code id="sdpp-selector-preview"><?php echo esc_html($active_sel); ?></code>)</summary>
                    <div class="sdpp-details-body">
                        <label>Key selector
                            <input type="text" id="sdpp-selector" value="<?php echo esc_attr($active_sel); ?>" placeholder="press1">
                        </label>
                        <p class="description">Use a fresh selector name (for example <code>press2</code>) whenever you rotate keys so older published files stay verifiable.</p>
                    </div>
                </details>
                <p class="sdpp-actions">
                    <button type="button" class="button button-primary" id="sdpp-btn-generate">Create key &amp; publish /.well-known/sdpp/</button>
                </p>
                <details class="sdpp-details">
                    <summary>Already have a key? Choose its .pem file, or paste your .txt and .pub records</summary>
                    <div class="sdpp-details-body">
                        <label>Private key file (<code>.pem</code>): its domain and selector come from the file, and it never leaves this browser
                            <input type="file" id="sdpp-existing-pem" accept=".pem,.key">
                        </label>
                        <label>Key passphrase (encrypted keys only)
                            <input type="password" id="sdpp-existing-pass" autocomplete="off">
                        </label>
                        <p class="description" id="sdpp-existing-key-status" aria-live="polite"></p>
                        <label>Or the labeled key record (<code>&lt;hash-stem&gt;.txt</code>) for the domain and selector above
                            <textarea id="sdpp-paste-txt" rows="2" placeholder="v=SDPP1; d=example.org; s=press1; a=mldsa87; ph=..."></textarea>
                        </label>
                        <label>Optional labeled public key (<code>&lt;hash-stem&gt;.pub</code>)
                            <textarea id="sdpp-paste-pub" rows="2" placeholder="v=SDPP1; d=example.org; s=press1; a=mldsa87; p=..."></textarea>
                        </label>
                        <button type="button" class="button" id="sdpp-btn-save-existing">Save to WordPress</button>
                    </div>
                </details>
                <div id="sdpp-step1-status" class="sdpp-status" aria-live="polite"></div>
            </section>

            <!-- Step 2 -->
            <section class="sdpp-card" id="sdpp-step-2" hidden>
                <h2>2. Add one TXT record in your DNS provider</h2>
                <p>WordPress is already serving <code id="sdpp-live-wellknown-url"></code>. Use DNSSEC if available. Use a fresh selector and add this TXT record at your DNS host:</p>
                <table class="widefat striped sdpp-dns-table">
                    <tbody>
                        <tr><th>Type</th><td><code>TXT</code></td><td></td></tr>
                        <tr><th>Host / Name</th><td><code id="sdpp-dns-host"></code><p class="description" id="sdpp-dns-hint"></p></td><td><button type="button" class="button sdpp-copy" data-target="sdpp-dns-host">Copy</button></td></tr>
                        <tr><th>Value</th><td><code id="sdpp-dns-value" class="sdpp-break"></code></td><td><button type="button" class="button sdpp-copy" data-target="sdpp-dns-value">Copy</button></td></tr>
                    </tbody>
                </table>
                <p class="sdpp-actions">
                    <button type="button" class="button button-primary" id="sdpp-goto-3">I added the DNS record &rarr; Check live</button>
                </p>
            </section>

            <!-- Step 3 -->
            <section class="sdpp-card" id="sdpp-step-3" hidden>
                <h2>3. Check your domain</h2>
                <p>DNSSEC needs only the authenticated DNS record. For unsigned DNS, <a href="https://sdpp.net/publishers.html#witnesses">request a capture</a> and select both checks below. Three resolvers, the website record and a witness copy must agree before signing.</p>
                <p><label><input type="checkbox" id="sdpp-check-witnesses" checked> Check the public record for unsigned DNS. Internet Archive and Arquivo.pt see your IP address and key URL.</label></p>
                <p><label><input type="checkbox" id="sdpp-check-site"> Fetch the website files (.txt and optional .pub).</label></p>
                <p class="sdpp-actions">
                    <button type="button" class="button button-primary" id="sdpp-btn-check">Check domain setup</button>
                    <button type="button" class="button" id="sdpp-goto-4">Continue to sign media &rarr;</button>
                </p>
                <div id="sdpp-check-status" class="sdpp-status" aria-live="polite"></div>
            </section>

            <!-- Step 4 -->
            <section class="sdpp-card" id="sdpp-step-4"<?php echo $configured ? '' : ' hidden'; ?>>
                <h2>4. Sign Media Library files</h2>
                <p>Your <code>.pem</code> private key stays in your browser and is never uploaded to WordPress. It signs only as this site's active key, named in the key file's first lines. Supported formats (PDF, PNG, JPEG, WebP, GIF, MP4, DOCX, etc.) get an embedded signature; other formats get a <code>.sdpp</code> sidecar automatically.</p>
                <div class="sdpp-grid">
                    <label>Filter media files
                        <input type="search" id="sdpp-media-filter" placeholder="Search by title or filename…">
                    </label>
                    <label>Media Library file
                        <select id="sdpp-media-select"></select>
                    </label>
                    <label>Your private key file (<code>.pem</code>)
                        <input type="file" id="sdpp-pem-file" accept=".pem,.key">
                    </label>
                    <label>Key passphrase
                        <input type="password" id="sdpp-sign-pass" autocomplete="off">
                    </label>
                </div>
                <p class="description" id="sdpp-key-help"><?php echo $configured
                    ? 'Choose the key file that signs as <code>' . esc_html($active_sel . '._sdpp.' . $settings['domain']) . '</code>.'
                    : 'Create or save an active key in Step 1 first.'; ?></p>
                <div id="sdpp-key-status" class="sdpp-status" aria-live="polite"></div>
                <p class="sdpp-actions">
                    <label><input type="checkbox" id="sdpp-browser-evidence" <?php checked(!empty($settings['timestamp'])); ?>> Add DNSSEC evidence. Cloudflare sees the domain and selector; Certum receives a hash and nonce via rfc3161.ai.moda. The resolver and relay see your IP.</label><br>
                    <button type="button" class="button button-primary" id="sdpp-btn-sign-browser">Sign selected file in browser</button>
                </p>
                <div id="sdpp-sign-status" class="sdpp-status" aria-live="polite"></div>

                <details class="sdpp-details" style="margin-top: 18px;"<?php echo !empty($settings['auto_sign']) ? ' open' : ''; ?>>
                    <summary>Advanced: Automatic background signing on upload (optional server CLI)</summary>
                    <div class="sdpp-details-body">
                        <p class="sdpp-cli-badge <?php echo $cli['ready'] ? 'is-ok' : ($cli['proc_ok'] && $cli['cli_ok'] && $cli['key_ok'] ? 'is-error' : 'is-info'); ?>"><?php echo esc_html($cli['message']); ?></p>
                        <form method="post">
                            <?php wp_nonce_field('sdpp_save_advanced'); ?>
                            <table class="form-table">
                                <tr>
                                    <th>Auto-sign new uploads</th>
                                    <td><label><input type="checkbox" name="sdpp_auto_sign" value="1" <?php checked(!empty($settings['auto_sign'])); ?>> Sign administrator uploads only after editorial approval via the <code>sdpp_approved_for_signing</code> filter. Never approve unreviewed uploads.</label></td>
                                </tr>
                                <tr>
                                    <th>Embed signatures</th>
                                    <td><label><input type="checkbox" name="sdpp_embed" value="1" <?php checked(!empty($settings['embed'])); ?>> Embed inside PDF, images, video &amp; Office files (fall back to <code>.sdpp</code> sidecar for other types)</label></td>
                                </tr>
                                <tr>
                                    <th>Trusted timestamps</th>
                                    <td><label><input type="checkbox" name="sdpp_timestamp" value="1" <?php checked(!empty($settings['timestamp'])); ?>> Request DNSSEC evidence and a trusted timestamp (Cloudflare sees the selector; Certum, or DigiCert / Sectigo for a signature alone, receives a hash and nonce)</label></td>
                                </tr>
                                <tr>
                                    <th><code>sdpp</code> binary path</th>
                                    <td><input type="text" class="regular-text" name="sdpp_cli_path" value="<?php echo esc_attr((string) $settings['cli_path']); ?>" placeholder="/usr/local/bin/sdpp"></td>
                                </tr>
                            </table>
                            <p class="description">For security, keep your private key path and passphrase in <code>wp-config.php</code> (never in the database):<br>
                            <code>define('SDPP_KEY_PATH', '/path/outside/webroot/press1.pem');</code><br>
                            <code>define('SDPP_KEY_PASSPHRASE', 'your-passphrase');</code></p>
                            <p class="description">The key file starts with the domain and selector it signs as. Nothing is signed unless they are this site's domain and active selector:<br>
                            <code>SDPP-Domain: <?php echo esc_html((string) $settings['domain']); ?></code><br>
                            <code>SDPP-Selector: <?php echo esc_html($active_sel); ?></code></p>
                            <p><button type="submit" name="sdpp_save_advanced" value="1" class="button">Save automation settings</button></p>
                        </form>
                    </div>
                </details>

                <details class="sdpp-details">
                    <summary>Shortcodes for posts &amp; pages</summary>
                    <div class="sdpp-details-body">
                        <p style="margin:0;">Add <code>[sdpp_download id="123"]</code> or <code>[sdpp_badge id="123"]</code> to show a reader-friendly download and verification link.</p>
                    </div>
                </details>
            </section>

            <?php if ($publications) : ?>
            <section class="sdpp-card">
                <h2>Published selectors on this site</h2>
                <table class="widefat striped">
                    <thead><tr><th>Selector</th><th>Key record (<code>/.well-known/sdpp/</code>)</th><th>Status</th></tr></thead>
                    <tbody>
                        <?php foreach ($publications as $stem => $data) : ?>
                        <?php
                        $sel = $data['s'];
                        $path = '/.well-known/sdpp/' . $stem;
                        $url = 'https://' . $data['d'] . $path;
                        ?>
                        <tr>
                            <td><code><?php echo esc_html((string) $sel); ?></code><?php echo $sel === $settings['active_selector'] ? ' <strong>(active)</strong>' : ''; ?></td>
                            <td>
                                <a href="<?php echo esc_url($url . '.txt'); ?>" target="_blank" rel="noopener"><?php echo esc_html($path); ?>.txt</a>
                                <?php if (!empty($data['pub'])) : ?>
                                    &middot; <a href="<?php echo esc_url($url . '.pub'); ?>" target="_blank" rel="noopener">.pub</a>
                                <?php endif; ?>
                            </td>
                            <td><?php echo esc_html(SDPP_Validator::is_revocation_record($data['dns']) ? 'Revoked'
                                : (str_contains($data['dns'], '; na=') ? 'Retired' : 'Published')); ?></td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </section>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * @param array<string, string> $columns
     * @return array<string, string>
     */
    public static function add_media_column(array $columns): array {
        $columns['sdpp_provenance'] = 'SDPP';
        return $columns;
    }

    public static function render_media_column(string $column, int $post_id): void {
        if ($column !== 'sdpp_provenance') {
            return;
        }
        if (get_post_meta($post_id, '_sdpp_signed', true) === '1') {
            $mode = (string) get_post_meta($post_id, '_sdpp_mode', true);
            $sel = (string) get_post_meta($post_id, '_sdpp_selector', true);
            echo '<span class="sdpp-pill">Signed (' . esc_html($mode ?: 'sdpp') . ', ' . esc_html($sel) . ')</span>';
            $sidecar = (string) get_post_meta($post_id, '_sdpp_sidecar_url', true);
            if ($sidecar !== '') {
                echo ' <a href="' . esc_url($sidecar) . '">.sdpp</a>';
            }
        } else {
            $sign_url = add_query_arg(
                ['page' => 'sdpp-provenance', 'attachment_id' => $post_id],
                admin_url('options-general.php')
            ) . '#step-4';
            echo '<a href="' . esc_url($sign_url) . '">Sign&hellip;</a>';
        }
    }

    /**
     * Shortcode [sdpp_badge id="123"] showing verification status and verifier link.
     *
     * @param array<string, mixed> $atts
     */
    public static function shortcode_badge(array $atts): string {
        $atts = shortcode_atts(['id' => 0], $atts, 'sdpp_badge');
        $id = (int) $atts['id'];
        if ($id <= 0 || get_post_meta($id, '_sdpp_signed', true) !== '1') {
            return '';
        }
        $domain = (string) get_post_meta($id, '_sdpp_domain', true);
        $sidecar = (string) get_post_meta($id, '_sdpp_sidecar_url', true);
        $html = '<span class="sdpp-badge">Digitally signed by <strong>' . esc_html($domain) . '</strong> (SDPP) &middot; ';
        if ($sidecar !== '') {
            $html .= '<a href="' . esc_url($sidecar) . '" download>Download .sdpp signature</a> &middot; ';
        }
        $html .= '<a href="https://sdpp.net/verify-file.html" target="_blank" rel="noopener">Verify file</a></span>';
        return $html;
    }

    /**
     * Shortcode [sdpp_download id="123" label="Download signed file"].
     *
     * @param array<string, mixed> $atts
     */
    public static function shortcode_download(array $atts): string {
        $atts = shortcode_atts(['id' => 0, 'label' => ''], $atts, 'sdpp_download');
        $id = (int) $atts['id'];
        $url = $id > 0 ? wp_get_attachment_url($id) : false;
        if (!is_string($url) || $url === '') {
            return '';
        }
        $label = $atts['label'] !== '' ? (string) $atts['label'] : (get_the_title($id) ?: basename($url));
        $badge = self::shortcode_badge(['id' => $id]);
        return '<div class="sdpp-download"><a class="sdpp-download-link" href="' . esc_url($url) . '" download>'
            . esc_html($label) . '</a>' . ($badge !== '' ? '<br>' . $badge : '') . '</div>';
    }
}
