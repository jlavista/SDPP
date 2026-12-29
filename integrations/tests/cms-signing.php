<?php
/**
 * Fail-closed signing tests for the WordPress, Drupal and OJS integrations (PHP 8.1+).
 *
 * A fake `sdpp` CLI records each run, writes a "signed" copy to --out and prints the JSON a test chooses. Signing must
 * refuse a key file whose label is not the configured domain and active selector, a configured record that cannot
 * sign, and a CLI result that names another identity or key, with trusted timestamps on and off. Every refusal must
 * leave the original file, its .sdpp sidecar and the CMS metadata untouched.
 *
 * Run with: php integrations/tests/cms-signing.php
 */

declare(strict_types=1);

namespace Drupal\Core\Config {
    interface ConfigFactoryInterface {
        public function get($name);
    }
}

namespace Drupal\Core\File {
    interface FileSystemInterface {
        public function realpath($uri);
    }
}

namespace Drupal\Core\Logger {
    interface LoggerChannelFactoryInterface {
        public function get($channel);
    }
}

namespace Drupal\Core\Site {
    final class Settings {
        /** @var array<string, mixed> */
        public static array $values = [];

        public static function get($name, $default = null) {
            return self::$values[$name] ?? $default;
        }
    }
}

namespace Drupal\file {
    interface FileInterface {
        public function getFileUri();
        public function setSize($size);
        public function save();
    }
}

namespace PKP\config {
    final class Config {
        /** @var array<string, array<string, string>> */
        public static array $values = [];

        public static function getVar($section, $key, $default = null) {
            return self::$values[$section][$key] ?? $default;
        }
    }
}

namespace PKP\plugins {
    class GenericPlugin {
        /** @var array<int, array<string, mixed>> */
        public array $settings = [];

        public function getSetting($contextId, $name) {
            return $this->settings[(int) $contextId][$name] ?? null;
        }

        public function updateSetting($contextId, $name, $value, $type = null): void {
            $this->settings[(int) $contextId][$name] = $value;
        }
    }
}

namespace {
    define('ABSPATH', __DIR__ . '/');

    // --- Just enough WordPress -------------------------------------------------------------------------------------
    $GLOBALS['wp'] = ['options' => [], 'meta' => [], 'files' => [], 'approved' => true, 'uploads' => ''];

    function get_option($name, $default = false) {
        return $GLOBALS['wp']['options'][$name] ?? $default;
    }
    function maybe_serialize($value) { return serialize($value); }
    function wp_cache_delete($key, $group) {}
    $wpdb = new class {
        public string $options = 'wp_options';
        public ?array $interveningWrite = null;
        public function prepare($query, ...$args) { return $args; }
        public function query($args) {
            if (count($args) === 2) {
                [$name, $value] = $args;
                $expected = null;
            } else {
                [$value, $name, $expected] = $args;
            }
            if ($this->interveningWrite !== null) {
                $GLOBALS['wp']['options'][$name] = $this->interveningWrite;
                $this->interveningWrite = null;
            }
            $actual = get_option($name, null);
            if (($actual === null ? null : serialize($actual)) !== $expected) {
                return 0;
            }
            $GLOBALS['wp']['options'][$name] = unserialize($value, ['allowed_classes' => false]);
            return 1;
        }
    };
    function wp_parse_url($url, $component = -1) {
        return parse_url($url, $component);
    }
    function home_url($path = '') {
        return 'https://example.org' . $path;
    }
    function get_attached_file($id) {
        return $GLOBALS['wp']['files'][$id] ?? false;
    }
    function wp_get_attachment_url($id) {
        return 'https://example.org/wp-content/uploads/' . basename((string) get_attached_file($id));
    }
    function wp_generate_password($length = 12, $special = true, $extra = false) {
        return substr(bin2hex(random_bytes($length)), 0, $length);
    }
    function get_post_meta($id, $key = '', $single = false) {
        return $GLOBALS['wp']['meta'][$id][$key] ?? '';
    }
    function update_post_meta($id, $key, $value) {
        $GLOBALS['wp']['meta'][$id][$key] = $value;
        return true;
    }
    function delete_post_meta($id, $key) {
        unset($GLOBALS['wp']['meta'][$id][$key]);
        return true;
    }
    function esc_url_raw($url) {
        return $url;
    }
    function current_user_can($capability, ...$args) {
        return true;
    }
    function get_post_field($field, $id) {
        return 1;
    }
    function get_current_user_id() {
        return 1;
    }
    function apply_filters($hook, $value, ...$args) {
        return $hook === 'sdpp_approved_for_signing' ? $GLOBALS['wp']['approved'] : $value;
    }
    function get_post_type($id) {
        return isset($GLOBALS['wp']['files'][$id]) ? 'attachment' : false;
    }
    function wp_upload_dir() {
        return ['basedir' => $GLOBALS['wp']['uploads']];
    }
    function sanitize_key($key) {
        return (string) preg_replace('/[^a-z0-9_\-]/', '', strtolower((string) $key));
    }

    class WP_Error {
        public function __construct(public string $code = '', public string $message = '', public mixed $data = '') {}
    }
    class WP_REST_Response {
        public function __construct(public mixed $data = null, public int $status = 200) {}
    }
    class WP_REST_Request {
        /** @param array<string, mixed> $params */
        public function __construct(private array $params) {}
        public function get_param($key) {
            return $this->params[$key] ?? null;
        }
        public function get_json_params() {
            return $this->params;
        }
        public function get_file_params() {
            return [];
        }
    }

    // --- Just enough Drupal ----------------------------------------------------------------------------------------
    final class FakeConfig {
        /** @param array<string, mixed> $values */
        public function __construct(private array $values) {}
        public function get($key) {
            return $this->values[$key] ?? null;
        }
    }
    final class FakeConfigFactory implements \Drupal\Core\Config\ConfigFactoryInterface {
        /** @var array<string, mixed> */
        public array $values = [];
        public function get($name) {
            return new FakeConfig($this->values);
        }
    }
    final class FakeFileSystem implements \Drupal\Core\File\FileSystemInterface {
        public function realpath($uri) {
            return $uri;
        }
    }
    final class FakeLogger {
        /** @var list<string> */
        public array $lines = [];
        public function warning($message, $context = []) {
            $this->lines[] = strtr((string) $message, $context);
        }
        public function info($message, $context = []) {
            $this->lines[] = strtr((string) $message, $context);
        }
    }
    final class FakeLoggerFactory implements \Drupal\Core\Logger\LoggerChannelFactoryInterface {
        public FakeLogger $logger;
        public function __construct() {
            $this->logger = new FakeLogger();
        }
        public function get($channel) {
            return $this->logger;
        }
    }
    final class FakeFile implements \Drupal\file\FileInterface {
        /** @var list<string> */
        public array $calls = [];
        public function __construct(private string $path) {}
        public function getFileUri() {
            return $this->path;
        }
        public function setSize($size) {
            $this->calls[] = 'setSize';
        }
        public function save() {
            $this->calls[] = 'save';
        }
    }

    $root = dirname(__DIR__);
    require_once $root . '/wordpress/includes/class-sdpp-validator.php';
    require_once $root . '/wordpress/includes/class-sdpp-signer.php';
    require_once $root . '/wordpress/includes/class-sdpp-rest.php';
    require_once $root . '/drupal/src/Service/SdppValidator.php';
    require_once $root . '/drupal/src/Service/SdppSigner.php';
    require_once $root . '/ojs/SdppPlugin.php';

    // --- Helpers ---------------------------------------------------------------------------------------------------
    $failures = 0;
    function check(bool $cond, string $msg): void {
        global $failures;
        if (!$cond) {
            fwrite(STDERR, "FAIL: {$msg}\n");
            $failures++;
        } else {
            echo "OK: {$msg}\n";
        }
    }

    $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sdpp-cms-signing-' . bin2hex(random_bytes(4));
    mkdir($base, 0700, true);
    ini_set('error_log', $base . DIRECTORY_SEPARATOR . 'php-error.log');

    /**
     * A fake sdpp CLI. It is this PHP binary, which every platform reports as executable: the signers run
     * `<cli> sign FILE ...` in FILE's folder, so PHP runs the script named `sign` there. The script records its
     * arguments, writes a signed copy to --out and prints the JSON in control.json.
     */
    function fake_cli(string $dir, string $docs): string {
        $control = var_export($dir, true);
        file_put_contents($docs . DIRECTORY_SEPARATOR . 'sign', <<<PHP
<?php
\$control = json_decode((string) file_get_contents({$control} . '/control.json'), true);
file_put_contents({$control} . '/calls.jsonl', json_encode(\$argv) . "\\n", FILE_APPEND);
\$out = \$argv[array_search('--out', \$argv, true) + 1];
file_put_contents(\$out, file_get_contents(\$argv[1]) . "\\n%signed by the fake sdpp CLI\\n");
echo json_encode(['path' => \$out] + \$control);
PHP);
        return PHP_BINARY;
    }

    /** @param array<string, mixed> $json */
    function cli_returns(string $dir, array $json): void {
        file_put_contents($dir . '/control.json', json_encode($json));
    }

    /** @return list<list<string>> */
    function cli_calls(string $dir): array {
        $log = $dir . '/calls.jsonl';
        $lines = is_file($log) ? file($log, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : [];
        return array_map(static fn(string $l): array => json_decode($l, true), $lines ?: []);
    }

    /** Every file in a folder with its bytes. @return array<string, string> */
    function files_in(string $dir): array {
        $out = [];
        foreach (glob($dir . DIRECTORY_SEPARATOR . '*') ?: [] as $path) {
            $out[basename($path)] = (string) file_get_contents($path);
        }
        ksort($out);
        return $out;
    }

    function key_file(?string $domain, ?string $selector): string {
        $pem = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIGkMGAGCSqGSIb3DQEFDTBTMDIGCSqGSIb3DQEFDDAlBBAAAQIDBAUGBwgJCgsM\n-----END ENCRYPTED PRIVATE KEY-----\n";
        return $domain === null ? $pem : "SDPP-Domain: {$domain}\r\nSDPP-Selector: {$selector}\r\n\r\n{$pem}";
    }

    function remove_tree(string $dir): void {
        foreach (array_diff(scandir($dir) ?: [], ['.', '..']) as $name) {
            $path = $dir . DIRECTORY_SEPARATOR . $name;
            is_dir($path) ? remove_tree($path) : @unlink($path);
        }
        @rmdir($dir);
    }

    foreach (['SDPP_CLI_PATH', 'SDPP_KEY_PATH', 'SDPP_KEY_PASSPHRASE'] as $name) {
        putenv($name);
    }

    // A published key: the fake signature records below carry its public key.
    $pub = random_bytes(2592);
    $ph = base64_encode(hash('sha512', $pub, true));
    $txt = "v=SDPP1; a=mldsa87; ph={$ph}";
    $otherPub = random_bytes(2592);
    $otherTxt = 'v=SDPP1; a=mldsa87; ph=' . SdppPublication::fingerprint($otherPub);
    $good = ['domain' => 'example.org', 'selector' => 'press1', 'dns_txt' => $txt, 'algorithm' => 'mldsa87', 'timestamp' => null, 'warnings' => []];

    // Each case: a key file, the active selector's record, what the CLI reports (null: the CLI must never run) and why
    // signing is refused.
    $labeled = key_file('example.org', 'press1');
    $resultMismatch = 'did not sign as press1._sdpp.example.org';
    $refusals = [
        'a key file labeled for another domain' => ['key' => key_file('other.org', 'press1'), 'record' => $txt, 'cli' => null,
            'why' => 'signs as press1._sdpp.other.org'],
        'a key file labeled for another selector' => ['key' => key_file('example.org', 'press2'), 'record' => $txt, 'cli' => null,
            'why' => 'signs as press2._sdpp.example.org'],
        'an unlabeled key file' => ['key' => key_file(null, null), 'record' => $txt, 'cli' => null, 'why' => 'must begin with the lines'],
        'a revoked record' => ['key' => $labeled, 'record' => 'v=SDPP1; a=mldsa87; ph=', 'cli' => null, 'why' => 'has no active key record'],
        'a retired record' => ['key' => $labeled, 'record' => "{$txt}; na=1700000000", 'cli' => null, 'why' => 'has no active key record'],
        'no published record' => ['key' => $labeled, 'record' => null, 'cli' => null, 'why' => 'has no active key record'],
        'a CLI result for another domain' => ['key' => $labeled, 'record' => $txt, 'cli' => ['domain' => 'other.org'] + $good, 'why' => $resultMismatch],
        'a CLI result for another selector' => ['key' => $labeled, 'record' => $txt, 'cli' => ['selector' => 'press2'] + $good, 'why' => $resultMismatch],
        'a CLI result with another key' => ['key' => $labeled, 'record' => $txt, 'cli' => ['dns_txt' => $otherTxt] + $good, 'why' => $resultMismatch],
        'a CLI result without its key record' => ['key' => $labeled, 'record' => $txt, 'cli' => array_diff_key($good, ['dns_txt' => 1]),
            'why' => $resultMismatch],
    ];
    $match = ['a matching key file and CLI result' => ['key' => $labeled, 'record' => $txt, 'cli' => $good, 'why' => '']];
    $selectorsFor = static function (?string $record) use ($otherPub, $pub, $ph): array {
        $selectors = SdppPublication::merge([], 'example.org', 'press2', json_encode([
            'v' => 'SDPP1', 'd' => 'example.org', 's' => 'press2', 'a' => 'mldsa87',
            'p' => base64_encode($otherPub), 'ph' => SdppPublication::fingerprint($otherPub),
        ], JSON_UNESCAPED_SLASHES) . "\n");
        if ($record !== null) {
            $algorithm = explode('; ', substr($record, strlen('v=SDPP1; a=')), 2)[0];
            $fields = ['v' => 'SDPP1', 'd' => 'example.org', 's' => 'press1', 'a' => $algorithm];
            if (!str_ends_with($record, 'ph=')) {
                $fields['p'] = base64_encode($pub);
            }
            $fields['ph'] = SDPP_Validator::extract_ph($record);
            if (str_contains($record, '; na=')) {
                $fields['na'] = (int) explode('; na=', $record)[1];
            }
            $selectors['press1'] = ['d' => 'example.org', 's' => 'press1', 'ph' => $ph,
                'json' => json_encode($fields, JSON_UNESCAPED_SLASHES)];
        }
        return $selectors;
    };

    /** A fresh folder with a document, an earlier sidecar, a key file and the fake CLI. */
    $prepare = static function (string $keyText) use ($base): array {
        $dir = $base . DIRECTORY_SEPARATOR . bin2hex(random_bytes(4));
        $docs = $dir . DIRECTORY_SEPARATOR . 'uploads';
        mkdir($docs, 0700, true);
        $cli = fake_cli($dir, $docs);
        file_put_contents($docs . DIRECTORY_SEPARATOR . 'report.pdf', "%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n");
        file_put_contents($docs . DIRECTORY_SEPARATOR . 'report.pdf.sdpp', "v=1; an earlier signature\n");
        file_put_contents($dir . DIRECTORY_SEPARATOR . 'key.pem', $keyText);
        return [$dir, $cli, $docs, $docs . DIRECTORY_SEPARATOR . 'report.pdf', $dir . DIRECTORY_SEPARATOR . 'key.pem'];
    };

    // The label reader agrees with the shared key file vectors. IDNA validity is left to the CLI, which refuses such a
    // key file before signing.
    $vectors = json_decode((string) file_get_contents($root . '/../fixtures/sdpp-keyfile-vectors-00.json'), true);
    $drupalValidator = new \Drupal\sdpp\Service\SdppValidator();
    foreach ($vectors['cases'] as $case) {
        if ($case['id'] === 'invalid-idna') {
            continue;
        }
        $want = $case['expect'] === 'load'
            ? ['domain' => $case['domain'], 'selector' => $case['selector'], 'encrypted' => $case['encrypted']] : null;
        $got = [SDPP_Validator::parse_key_file_label($case['file']), $drupalValidator->parseKeyFileLabel($case['file']),
            SdppValidator::parseKeyFileLabel($case['file'])];
        check($got === [$want, $want, $want], "key file vector {$case['id']}: WordPress, Drupal and OJS read the label alike");
    }

    $log = $base . DIRECTORY_SEPARATOR . 'php-error.log';
    try {
        foreach ([true, false] as $timestamps) {
            $ts = $timestamps ? 'timestamps on' : 'timestamps off';

            // --- WordPress: server-side CLI signing ---------------------------------------------------------------
            foreach (['embedded', 'detached'] as $mode) {
                foreach ($refusals + $match as $name => $case) {
                    [$dir, $cli, $docs, $file, $keyPath] = $prepare($case['key']);
                    cli_returns($dir, ($case['cli'] ?? $good) + ['mode' => $mode]);
                    $GLOBALS['wp']['options']['sdpp_provenance_settings'] = ['domain' => 'example.org', 'active_selector' => 'press1',
                        'selectors' => $selectorsFor($case['record']), 'auto_sign' => true, 'embed' => $mode === 'embedded',
                        'timestamp' => $timestamps, 'cli_path' => $cli];
                    $GLOBALS['wp']['files'] = [7 => $file];
                    $GLOBALS['wp']['meta'] = [7 => ['_sdpp_signed' => '1', '_sdpp_selector' => 'press0', '_sdpp_mode' => 'detached']];
                    $metaBefore = $GLOBALS['wp']['meta'];
                    $before = files_in($docs);
                    putenv('SDPP_KEY_PATH=' . $keyPath);
                    $result = SDPP_Signer::sign_attachment_with_cli(7);
                    $calls = cli_calls($dir);
                    $after = files_in($docs);
                    $label = "WordPress ({$mode}, {$ts}) with {$name}";
                    if ($case['why'] === '') {
                        check($result['ok'] && ($result['mode'] ?? '') === $mode && str_contains($result['message'], 'as press1._sdpp.example.org'),
                            "$label signs and names the key: " . $result['message']);
                        check(count($calls) === 1 && !array_intersect(['--domain', '--selector'], $calls[0])
                            && in_array('--no-timestamp', $calls[0], true) === !$timestamps, "$label runs the CLI without --domain or --selector");
                        check(array_keys($after) === array_keys($before)
                            && ($after['report.pdf'] !== $before['report.pdf']) === ($mode === 'embedded')
                            && ($after['report.pdf.sdpp'] !== $before['report.pdf.sdpp']) === ($mode === 'detached'),
                            "$label replaces only the " . ($mode === 'embedded' ? 'file' : 'sidecar') . ' and leaves no temporary file');
                        check($GLOBALS['wp']['meta'][7]['_sdpp_selector'] === 'press1' && $GLOBALS['wp']['meta'][7]['_sdpp_domain'] === 'example.org'
                            && $GLOBALS['wp']['meta'][7]['_sdpp_mode'] === $mode, "$label records the key's name");
                        continue;
                    }
                    check(!$result['ok'] && str_contains($result['message'], $case['why']), "$label refuses: " . $result['message']);
                    check(count($calls) === ($case['cli'] === null ? 0 : 1), $case['cli'] === null ? "$label never runs the CLI" : "$label checks the CLI result");
                    check($after === $before, "$label leaves the file and sidecar untouched");
                    check($GLOBALS['wp']['meta'] === $metaBefore, "$label leaves the metadata untouched");
                }
            }

            // --- Drupal --------------------------------------------------------------------------------------------
            foreach (['embedded', 'detached'] as $mode) {
                foreach ($refusals + $match as $name => $case) {
                    [$dir, $cli, $docs, $file, $keyPath] = $prepare($case['key']);
                    cli_returns($dir, ($case['cli'] ?? $good) + ['mode' => $mode]);
                    \Drupal\Core\Site\Settings::$values = ['sdpp_cli_path' => $cli, 'sdpp_key_path' => $keyPath, 'sdpp_key_passphrase' => 'secret'];
                    $configFactory = new FakeConfigFactory();
                    $configFactory->values = ['domain' => 'example.org', 'active_selector' => 'press1', 'selectors' => $selectorsFor($case['record']),
                        'embed' => $mode === 'embedded', 'timestamp' => $timestamps];
                    $signer = new \Drupal\sdpp\Service\SdppSigner($configFactory, new FakeFileSystem(), new FakeLoggerFactory(), $drupalValidator);
                    $entity = new FakeFile($file);
                    $before = files_in($docs);
                    $result = $signer->signFileEntity($entity);
                    $calls = cli_calls($dir);
                    $after = files_in($docs);
                    $label = "Drupal ({$mode}, {$ts}) with {$name}";
                    if ($case['why'] === '') {
                        check($result['ok'] && ($result['mode'] ?? '') === $mode && str_contains($result['message'], 'as press1._sdpp.example.org'),
                            "$label signs and names the key: " . $result['message']);
                        check(count($calls) === 1 && !array_intersect(['--domain', '--selector'], $calls[0])
                            && in_array('--no-timestamp', $calls[0], true) === !$timestamps, "$label runs the CLI without --domain or --selector");
                        check(array_keys($after) === array_keys($before)
                            && ($after['report.pdf'] !== $before['report.pdf']) === ($mode === 'embedded')
                            && ($after['report.pdf.sdpp'] !== $before['report.pdf.sdpp']) === ($mode === 'detached'),
                            "$label replaces only the signed output and leaves no temporary file");
                        check($entity->calls === ($mode === 'embedded' ? ['setSize', 'save'] : []), "$label updates the file entity only for an embedded signature");
                        continue;
                    }
                    check(!$result['ok'] && str_contains($result['message'], $case['why']), "$label refuses: " . $result['message']);
                    check(count($calls) === ($case['cli'] === null ? 0 : 1), $case['cli'] === null ? "$label never runs the CLI" : "$label checks the CLI result");
                    check($after === $before, "$label leaves the file and sidecar untouched");
                    check($entity->calls === [], "$label leaves the file entity untouched");
                }
            }

            // --- OJS: embedded PDF galleys only -------------------------------------------------------------------
            $fallback = ['a CLI result that fell back to a sidecar' => ['key' => $labeled, 'record' => $txt, 'cli' => ['mode' => 'detached'] + $good,
                'why' => 'could not carry an embedded']];
            foreach ($refusals + $fallback + $match as $name => $case) {
                [$dir, $cli, $docs, $file, $keyPath] = $prepare($case['key']);
                cli_returns($dir, ($case['cli'] ?? $good) + ['mode' => 'embedded']);
                \PKP\config\Config::$values = ['sdpp' => ['cli_path' => $cli, 'key_path' => $keyPath, 'key_passphrase' => 'secret'],
                    'files' => ['files_dir' => $dir]];
                $plugin = new SdppPlugin();
                $plugin->settings[3] = ['autoSign' => true, 'domain' => 'example.org', 'activeSelector' => 'press1',
                    'selectors' => $selectorsFor($case['record']), 'timestamp' => $timestamps, 'cliPath' => ''];
                $galley = new class {
                    public function isPdfGalley() {
                        return true;
                    }
                    public function getFile() {
                        return new class {
                            public function getData($key) {
                                return $key === 'path' ? 'uploads/report.pdf' : null;
                            }
                        };
                    }
                };
                $publication = new class([$galley]) {
                    public function __construct(private array $galleys) {}
                    public function getData($key) {
                        return $key === 'galleys' ? $this->galleys : null;
                    }
                    public function getId() {
                        return 42;
                    }
                };
                $submission = new class {
                    public function getData($key) {
                        return $key === 'contextId' ? 3 : null;
                    }
                };
                $settingsBefore = $plugin->settings;
                $before = files_in($docs);
                file_put_contents($log, '');
                $plugin->handlePublicationPublish('Publication::publish', [$publication, null, $submission]);
                $calls = cli_calls($dir);
                $after = files_in($docs);
                $label = "OJS ({$ts}) with {$name}";
                if ($case['why'] === '') {
                    check(count($calls) === 1 && in_array('--embed', $calls[0], true) && !array_intersect(['--domain', '--selector'], $calls[0])
                        && in_array('--no-timestamp', $calls[0], true) === !$timestamps, "$label runs the CLI with --embed and without --domain or --selector");
                    check(array_keys($after) === array_keys($before) && $after['report.pdf'] !== $before['report.pdf']
                        && $after['report.pdf.sdpp'] === $before['report.pdf.sdpp'], "$label replaces the galley and leaves no temporary file");
                    check(($plugin->settings[3]['signedPublications'][42]['selector'] ?? '') === 'press1', "$label records the signed publication");
                    continue;
                }
                check(str_contains((string) file_get_contents($log), $case['why']), "$label refuses: " . trim((string) file_get_contents($log)));
                check(count($calls) === ($case['cli'] === null ? 0 : 1), $case['cli'] === null ? "$label never runs the CLI" : "$label checks the CLI result");
                check($after === $before, "$label leaves the galley untouched");
                check($plugin->settings === $settingsBefore, "$label leaves the journal settings untouched");
            }
        }
        // --- Status text names the key ---------------------------------------------------------------------------------
        [$dir, $cli, , , $keyPath] = $prepare(key_file('example.org', 'press2'));
        $GLOBALS['wp']['options']['sdpp_provenance_settings'] = ['domain' => 'example.org', 'active_selector' => 'press1',
            'selectors' => $selectorsFor($txt), 'cli_path' => $cli];
        putenv('SDPP_KEY_PATH=' . $keyPath);
        $status = SDPP_Signer::cli_status();
        check(!$status['ready'] && $status['key_name'] === 'press2._sdpp.example.org'
            && str_contains($status['message'], 'press2._sdpp.example.org') && str_contains($status['message'], 'press1._sdpp.example.org'),
            'WordPress status names the key file and the active key when they differ');
        $GLOBALS['wp']['options']['sdpp_provenance_settings']['active_selector'] = 'press2';
        $status = SDPP_Signer::cli_status();
        check($status['ready'] && str_contains($status['message'], 'press2._sdpp.example.org'), 'WordPress status names the key it signs as');
        \Drupal\Core\Site\Settings::$values = ['sdpp_cli_path' => $cli, 'sdpp_key_path' => $keyPath];
        $configFactory = new FakeConfigFactory();
        $configFactory->values = ['domain' => 'example.org', 'active_selector' => 'press2', 'selectors' => $selectorsFor($txt)];
        $status = (new \Drupal\sdpp\Service\SdppSigner($configFactory, new FakeFileSystem(), new FakeLoggerFactory(), $drupalValidator))->getStatus();
        check($status['ready'] && str_contains($status['message'], 'press2._sdpp.example.org'), 'Drupal status names the key it signs as');
        \PKP\config\Config::$values = ['sdpp' => ['cli_path' => $cli, 'key_path' => $keyPath]];
        $status = SdppSigner::getStatus('example.org', 'press1', $txt);
        check(!$status['ready'] && $status['keyName'] === 'press2._sdpp.example.org', 'OJS status names the key file when it is another journal key');

        // --- WordPress approval rule ----------------------------------------------------------------------------------
        [$dir, $cli, $docs, $file, $keyPath] = $prepare(key_file('example.org', 'press1'));
        cli_returns($dir, $good + ['mode' => 'embedded']);
        $GLOBALS['wp']['options']['sdpp_provenance_settings'] = ['domain' => 'example.org', 'active_selector' => 'press1',
            'selectors' => $selectorsFor($txt), 'auto_sign' => true, 'embed' => true, 'timestamp' => false, 'cli_path' => $cli];
        $GLOBALS['wp']['files'] = [7 => $file];
        putenv('SDPP_KEY_PATH=' . $keyPath);
        $GLOBALS['wp']['approved'] = false;
        SDPP_Signer::maybe_auto_sign_attachment([], 7);
        check(cli_calls($dir) === [], 'WordPress never signs an upload without editorial approval');
        $GLOBALS['wp']['approved'] = true;
        SDPP_Signer::maybe_auto_sign_attachment([], 7);
        check(count(cli_calls($dir)) === 1 && str_contains(files_in($docs)['report.pdf'], 'signed by the fake sdpp CLI'),
            'WordPress signs an approved upload with the matching key');

        // --- WordPress browser signing: the REST endpoint applies the same rule ---------------------------------------
        $browserCases = [
            'the active key' => ['domain' => 'example.org', 'selector' => 'press1', 'active' => 'press1', 'record' => $txt, 'ok' => true],
            'another domain' => ['domain' => 'other.org', 'selector' => 'press1', 'active' => 'press1', 'record' => $txt, 'ok' => false],
            'a published selector that is not active' => ['domain' => 'example.org', 'selector' => 'press2', 'active' => 'press1', 'record' => $txt, 'ok' => false],
            'a retired active record' => ['domain' => 'example.org', 'selector' => 'press1', 'active' => 'press1', 'record' => "{$txt}; na=1700000000", 'ok' => false],
            'no active selector' => ['domain' => 'example.org', 'selector' => 'press1', 'active' => '', 'record' => $txt, 'ok' => false],
            'a record for another algorithm' => ['domain' => 'example.org', 'selector' => 'press1', 'active' => 'press1',
                'record' => str_replace('mldsa87', 'mldsa65', $txt), 'ok' => false],
        ];
        foreach ($browserCases as $name => $case) {
            [$dir, , $docs, $file] = $prepare(key_file('example.org', 'press1'));
            $GLOBALS['wp']['uploads'] = $docs;
            $GLOBALS['wp']['files'] = [9 => $file];
            $GLOBALS['wp']['meta'] = [9 => ['_sdpp_signed' => '1', '_sdpp_selector' => 'press0']];
            $GLOBALS['wp']['options']['sdpp_provenance_settings'] = ['domain' => 'example.org', 'active_selector' => $case['active'],
                'selectors' => $selectorsFor($case['record'])];
            $bh = base64_encode(hash_file('sha512', $file, true));
            $sidecar = "v=1; a=mldsa87; d={$case['domain']}; s={$case['selector']}; p=" . base64_encode($pub)
                . "; t=1700000000; bh={$bh}; b=" . base64_encode(random_bytes(4627)) . "\n";
            $metaBefore = $GLOBALS['wp']['meta'];
            $before = files_in($docs);
            $response = SDPP_REST::store_browser_signature(new WP_REST_Request(['id' => 9, 'mode' => 'detached',
                'domain' => $case['domain'], 'selector' => $case['selector'], 'sidecar' => $sidecar]));
            $label = "WordPress browser upload signed as {$name}";
            if ($case['ok']) {
                check($response instanceof WP_REST_Response && files_in($docs)['report.pdf.sdpp'] === $sidecar
                    && $GLOBALS['wp']['meta'][9]['_sdpp_selector'] === 'press1', "$label is stored");
                continue;
            }
            check($response instanceof WP_Error, "$label is refused: " . ($response instanceof WP_Error ? $response->message : ''));
            check(files_in($docs) === $before && $GLOBALS['wp']['meta'] === $metaBefore, "$label leaves the sidecar and metadata untouched");
        }

        unset($GLOBALS['wp']['options']['sdpp_provenance_settings']);
        $params = ['domain' => 'EXAMPLE.ORG.', 'selector' => 'press1', 'json' => $selectorsFor($txt)['press1']['json'] . "\n"];
        $save = static fn(array $params) => SDPP_REST::save_selector(new WP_REST_Request($params));
        $published = $save($params);
        $baseUrl = 'https://example.org/.well-known/sdpp/' . SdppPublication::stem($ph);
        check($published instanceof WP_REST_Response && $published->data['dns_txt'] === $txt &&
            $published->data['https_url'] === $baseUrl . '.json',
            'WordPress publishes JSON at the digest URL and returns separate unchanged DNS text');
        $before = SDPP_Validator::get_settings();
        $intervening = $before;
        $intervening['selectors']['press1']['json'] = $selectorsFor("$txt; na=500")['press1']['json'];
        $intervening['active_selector'] = '';
        $wpdb->interveningWrite = $intervening;
        $raced = $save($params);
        check($raced instanceof WP_Error && $raced->data['status'] === 409 && SDPP_Validator::get_settings() === $intervening,
            'WordPress cannot race a concurrent retirement and reactivate its key');
        $GLOBALS['wp']['options']['sdpp_provenance_settings'] = $before;
        check($save(['domain' => 'other.org', 'json' => str_replace('example.org', 'other.org', $params['json'])] + $params) instanceof WP_Error &&
            $save(['selector' => 'press2', 'json' => str_replace('press1', 'press2', $params['json'])] + $params) instanceof WP_Error &&
            $save(['json' => $txt] + $params) instanceof WP_Error && SDPP_Validator::get_settings() === $before,
            'WordPress refuses domain relabels, conflicting selectors and DNS lines as files without mutating settings');
        $plugin = new SdppPlugin();
        $plugin->settings[0] = $before;
        check($plugin->domainEntries('example.org', 3) === $before['selectors'] && !$plugin->domainEntries('other.org', 3),
            'OJS site-level records are served only under their own host');
        try {
            $plugin->domainEntries('example.org', 3, $before['selectors']);
            check(false, 'OJS refuses conflicts between journals');
        } catch (InvalidArgumentException $e) {
            check(true, 'OJS refuses conflicts between journals');
        }
        $retired = $save(['json' => $selectorsFor("$txt; na=123")['press1']['json'] . "\n"] + $params);
        check($retired instanceof WP_REST_Response && $retired->data['active_selector'] === '' &&
            $retired->data['https_url'] === $baseUrl . '.json' && $save($params) instanceof WP_Error,
            'WordPress retirement clears the active selector, preserves the key and fixes the cutoff');
        $tombstone = $selectorsFor('v=SDPP1; a=mldsa87; ph=')['press1']['json'];
        $revoked = $save(['json' => $tombstone . "\n"] + $params);
        check($revoked instanceof WP_REST_Response && $revoked->data['https_url'] === $baseUrl . '.json' &&
            $revoked->data['ph'] === $ph && $save($params) instanceof WP_Error &&
            SDPP_REST::delete_selector(new WP_REST_Request($params)) instanceof WP_Error,
            'WordPress preserves the old path and forbids reactivation and deletion of a tombstone');
        check(!SDPP_Validator::save_settings($before, ['auto_sign' => true] + $before) &&
            SDPP_Validator::get_settings()['selectors']['press1']['json'] === $tombstone, 'A stale advanced-form save cannot undo a WordPress tombstone');
        require __DIR__ . '/cms-concurrency.php';
    } finally {
        putenv('SDPP_KEY_PATH');
        remove_tree($base);
    }

    if ($failures > 0) {
        fwrite(STDERR, "{$failures} test(s) failed.\n");
        exit(1);
    }
    echo "All CMS signing tests passed.\n";
}
