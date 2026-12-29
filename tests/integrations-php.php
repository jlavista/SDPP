<?php
/**
 * Standalone PHP 8.2+ unit tests for WordPress, Drupal, and OJS SDPP integrations.
 * Run with: php tests/integrations-php.php
 */

declare(strict_types=1);

define('ABSPATH', __DIR__ . '/');

require_once __DIR__ . '/../integrations/wordpress/includes/class-sdpp-validator.php';
require_once __DIR__ . '/../integrations/drupal/src/Service/SdppValidator.php';
require_once __DIR__ . '/../integrations/ojs/SdppValidator.php';

$failures = 0;
function assertTrue(bool $cond, string $msg): void {
    global $failures;
    if (!$cond) {
        fwrite(STDERR, "FAIL: {$msg}\n");
        $failures++;
    } else {
        echo "OK: {$msg}\n";
    }
}

function rejects(callable $operation, string $msg): void {
    try {
        $operation();
        assertTrue(false, $msg);
    } catch (InvalidArgumentException $e) {
        assertTrue(true, $msg);
    }
}

function testPublications(): void {
    $source = __DIR__ . '/../integrations/';
    $helper = file_get_contents($source . 'wordpress/includes/SdppPublication.php');
    assertTrue($helper === file_get_contents($source . 'drupal/src/Service/SdppPublication.php') &&
        $helper === file_get_contents($source . 'ojs/SdppPublication.php'), 'Each independent CMS ships the identical publication helper');
    $abc = '3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==';
    assertTrue(SdppPublication::fingerprint('abc') === $abc && SdppPublication::stem($abc) === '3wxt-limt-mf5l-vtcb-one2', 'RFC 4648 encoding vector');
    foreach ([substr($abc, 0, -2), substr($abc, 0, -3) . 'x==', base64_encode(str_repeat('a', 63)), base64_encode(str_repeat('a', 65))] as $invalid) {
        rejects(fn() => SdppPublication::stem($invalid), 'Rejects noncanonical or wrong-length ph');
    }
    [$one, $two] = json_decode(file_get_contents(__DIR__ . '/../fixtures/sdpp-test-vectors-02.json'), true)['vectors'];
    $entries = [];
    foreach ([$one, $two] as $vector) {
        $d = $vector['domain'];
        $s = $vector['selector'];
        $entries = SdppPublication::merge($entries, $d, $s, $vector['https_body']);
        $stem = SdppPublication::stem($vector['key_fingerprint_base64']);
        assertTrue(SdppPublication::dns($entries, $d, $s) === $vector['dns_txt'], "$s DNS is unchanged");
        $download = SdppPublication::body($entries, $d, $stem);
        assertTrue($download === $vector['https_body'], "$s.json exact exported bytes");
        $file = SdppPublication::read($download);
        foreach (['', "\r\n", "\r", "\n\n"] as $ending) {
            rejects(fn() => SdppPublication::read(rtrim($download, "\n") . $ending), 'Rejects non-LF or extra JSON terminators');
        }
        assertTrue($file['d'] === $d && $file['s'] === $s && $file['ph'] === $vector['key_fingerprint_base64'] &&
            'https://' . $file['d'] . '/.well-known/sdpp/' . SdppPublication::stem($file['ph']) . '.json' === $vector['https_url'],
            "$s.json recovers original identity and URL from renamed contents alone");
        assertTrue(SdppPublication::body($entries, "sub.$d", $stem) === null &&
            SdppPublication::body($entries, $d, $s) === null, 'Cannot reuse records on another domain or selector path');
        foreach (['d' => $d, 's' => $s] as $tag => $value) {
            $field = "\"$tag\":\"$value\",";
            foreach (['', $field . $field, "\"$tag\":\"\","] as $bad) {
                rejects(fn() => SdppPublication::read(str_replace($field, $bad, $download), $d, $s), "Rejects missing, empty or duplicate $tag on JSON");
            }
        }
    }
    $body = $one['https_body'];
    $ph = $one['key_fingerprint_base64'];
    $digest = base64_decode($ph);
    $digest[12] = chr(ord($digest[12]) ^ 8);
    $collision = base64_encode($digest);
    assertTrue(SdppPublication::stem($collision) === SdppPublication::stem($ph), 'Bit 101 does not change the filename');
    $mismatch = str_replace($ph, $collision, $body);
    rejects(fn() => SdppPublication::merge([], 'example.org', 'key1', $mismatch), 'Rejects wrong full hash even at the same filename');
    foreach ([$body, $mismatch] as $conflict) {
        rejects(fn() => SdppPublication::merge($entries, 'example.org', 'other', str_replace('"key1"', '"other"', $conflict)), 'Rejects another selector at the same URL');
    }
    $digest[12] = chr(ord($digest[12]) ^ 16);
    assertTrue(SdppPublication::stem(base64_encode($digest)) !== SdppPublication::stem($ph), 'Bit 100 changes the filename');
    foreach (['example.org.', 'https://example.org', '*.example.org', 'example.org:443', 'example..org', 'example.org/a', 'example.123'] as $bad) {
        rejects(fn() => SdppPublication::read(str_replace('example.org', $bad, $body)), 'Rejects invalid file domain ' . $bad);
    }
    foreach ([$one['dns_txt'], $one['public_key_base64'], "\xef\xbb\xbf" . $body, ' ' . $body,
              str_replace('/', '\/', $body), str_replace('{', '{"$sdpp":1,', $body),
              str_replace('mldsa87', 'mldsa65', $body), str_replace('mldsa87', 'other', $body),
              str_replace('"p":', '"p":"","p":', $body), str_replace($ph, '', $body)] as $bad) {
        rejects(fn() => SdppPublication::merge([], 'example.org', 'key1', $bad), 'Only canonical JSON with the correct key is publishable');
    }
    $cutoff = static fn(string $na) => str_replace('}', ',"na":' . $na . '}', $body);
    foreach (['00', '-1', '1.1', '1e5', '"1"', '253402300800'] as $na) {
        rejects(fn() => SdppPublication::read($cutoff($na)), "Rejects invalid retirement $na");
    }
    rejects(fn() => SdppPublication::read($body, 'example.org', 'wrong'), 'Rejects unexpected selector');
    rejects(fn() => SdppPublication::read($body, 'sub.example.org', 'key1'), 'Rejects parent domain');
    $retired = SdppPublication::merge($entries, 'example.org', 'key1', $cutoff('100'));
    rejects(fn() => SdppPublication::merge($retired, 'example.org', 'key1', $cutoff('101')), 'Cannot move a cutoff');
    $tombstone = '{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","ph":""}' . "\n";
    rejects(fn() => SdppPublication::read(str_replace('}', ',"na":1}', $tombstone)), 'No retirement on tombstone');
    $revoked = SdppPublication::merge($retired, 'example.org', 'key1', $tombstone);
    $stem = SdppPublication::stem($ph);
    assertTrue(SdppPublication::body($revoked, 'example.org', $stem) === $tombstone &&
        $revoked['key2'] === $entries['key2'], 'Tombstone keeps the same URL and leaves the other record intact');
    rejects(fn() => SdppPublication::merge($revoked, 'example.org', 'key1', $body), 'Cannot reuse a revoked selector');
    rejects(fn() => SdppPublication::merge([], 'example.org', 'key1', $tombstone), 'Cannot guess a tombstone filename');

    $prefix = 'v=SDPP1; d=example.org; s=key1; a=mldsa87; ';
    $legacy = ['key1' => ['d' => 'example.org', 's' => 'key1', 'ph' => $ph, 'txt' => $prefix . "ph=$ph", 'pub' => '']];
    assertTrue(SdppPublication::dns($legacy, 'example.org', 'key1') === $one['dns_txt'] &&
        SdppPublication::body($legacy, 'example.org', $stem) === null, 'Missing public key preserves DNS without inventing JSON');
    unset($legacy['key1']['pub']);
    assertTrue(SdppPublication::dns($legacy, 'example.org', 'key1') === $one['dns_txt'] &&
        SdppPublication::jsonLine($legacy, 'example.org', 'key1') === '', 'Legacy selector without a key field stays reserved');
    rejects(fn() => SdppPublication::merge($legacy, 'example.org', 'other', str_replace('"key1"', '"other"', $body)), 'Legacy selector still reserves its path');
    rejects(fn() => SdppPublication::merge($legacy, 'example.org', 'key1', str_replace('"key2"', '"key1"', $two['https_body'])), 'Cannot replace legacy key');
    $upgraded = SdppPublication::merge($legacy, 'example.org', 'key1', $body);
    assertTrue(SdppPublication::body($upgraded, 'example.org', $stem) === $body, 'Upgrade with matching key material');
    $legacy['key1']['txt'] .= '; na=100';
    $mixed = SdppPublication::merge($legacy, 'example.org', 'key2', $two['https_body']);
    assertTrue($mixed['key1'] === $legacy['key1'] && SdppPublication::body($mixed, 'example.org', $stem) === null,
        'Publishing a new key does not erase or invent legacy records');
    $legacy['key1']['pub'] = $prefix . 'p=' . $one['public_key_base64'];
    assertTrue(SdppPublication::body($legacy, 'example.org', $stem) === $cutoff('100'), 'Legacy public key upgrades with cutoff and unescaped Base64');
    rejects(fn() => SdppPublication::merge($legacy, 'example.org', 'key1', $body), 'Upgrade cannot remove cutoff');
    $legacy['key1']['pub'] = $prefix . 'p=' . $two['public_key_base64'];
    rejects(fn() => SdppPublication::index($legacy, 'example.org'), 'Legacy key must match');
    $legacy['key1']['pub'] = '';
    $legacy['key1']['txt'] = $prefix . 'ph=';
    assertTrue(SdppPublication::body($legacy, 'example.org', $stem) === $tombstone, 'Legacy revocation retains original stem');
    $legacy['key1']['ph'] = $collision;
    rejects(fn() => SdppPublication::merge($legacy, 'example.org', 'other', str_replace('"key1"', '"other"', $body)), 'Different full digest cannot share a tombstone URL');
}

testPublications();

// 1. Validators: revocation detection & ph extraction across WP, Drupal, OJS.
$fakePub = random_bytes(2592);
$fakePubB64 = base64_encode($fakePub);
$fakePh = base64_encode(hash('sha512', $fakePub, true));
$validTxt = "v=SDPP1; a=mldsa87; ph={$fakePh}";
$revTxt = 'v=SDPP1; a=mldsa87; ph=';

assertTrue(SDPP_Validator::is_valid_key_record($validTxt), 'WP accepts valid mldsa87 key record');
assertTrue(!SDPP_Validator::is_revocation_record($validTxt), 'WP distinguishes active record from revocation');
assertTrue(SDPP_Validator::is_revocation_record($revTxt), 'WP detects revocation record');
assertTrue(SDPP_Validator::extract_ph($validTxt) === $fakePh, 'WP extracts exact ph fingerprint');
assertTrue(SDPP_Validator::extract_ph($revTxt) === '', 'WP returns empty ph on revocation');

$drupalVal = new \Drupal\sdpp\Service\SdppValidator();
assertTrue($drupalVal->isRevocationRecord($revTxt), 'Drupal detects revocation record');
assertTrue(!$drupalVal->isRevocationRecord($validTxt), 'Drupal distinguishes active key record');

assertTrue(SdppValidator::isRevocationRecord($revTxt), 'OJS detects revocation record');
assertTrue(!SdppValidator::isRevocationRecord($validTxt), 'OJS distinguishes active key record');

foreach (['WP' => [SDPP_Validator::class, 'can_update_key_record'], 'Drupal' => [$drupalVal, 'canUpdateKeyRecord'],
          'OJS' => [SdppValidator::class, 'canUpdateKeyRecord']] as $name => $allowed) {
    $retired = $validTxt . '; na=100';
    assertTrue($allowed($validTxt, $retired) && $allowed($retired, $revTxt), "$name allows retirement then revocation");
    assertTrue(!$allowed($retired, $validTxt) && !$allowed($retired, $validTxt . '; na=101'), "$name fixes the cutoff");
    assertTrue(!$allowed($revTxt, $validTxt) && !$allowed($validTxt, str_replace('87', '65', $revTxt)), "$name binds the algorithm and rejects reactivation");
}

// 2. WordPress detached & embedded signature upload validation (pure PHP).
$tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sdpp-php-test-' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0700, true);
try {
    $origFile = $tmpDir . DIRECTORY_SEPARATOR . 'report.pdf';
    $pdfContent = "%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\nstartxref\n28\n%%EOF\n";
    file_put_contents($origFile, $pdfContent);

    $bh = base64_encode(hash('sha512', $pdfContent, true));
    $sigB64 = base64_encode(random_bytes(4627));
    $record = "v=1; a=mldsa87; d=example.org; s=press1; p={$fakePubB64}; t=1700000000; bh={$bh}; b={$sigB64}\n";

    $badTag = SDPP_Validator::validate_detached_sidecar(str_replace('; b=', '; sig=', $record), $origFile, 'example.org', 'press1', $validTxt);
    assertTrue(!$badTag['ok'], 'WP rejects an unknown field in place of b');
    $sample = __DIR__ . '/../examples/dispatch.txt';
    $wire = file_get_contents($sample . '.sdpp');
    $fields = SDPP_Validator::parse_signature_record($wire);
    $keyLine = 'v=SDPP1; a=mldsa87; ph=' . base64_encode(hash('sha512', base64_decode($fields['p'], true), true));
    $real = SDPP_Validator::validate_detached_sidecar($wire, $sample, 'sdpp.net', 'pq1', $keyLine);
    assertTrue($real['ok'], 'WP accepts the published ML-DSA sidecar');

    $okDet = SDPP_Validator::validate_detached_sidecar($record, $origFile, 'example.org', 'press1', $validTxt);
    assertTrue($okDet['ok'] === true, 'WP accepts valid detached sidecar matching file SHA-512 and published ph');

    $badDomain = SDPP_Validator::validate_detached_sidecar($record, $origFile, 'evil.example', 'press1', $validTxt);
    assertTrue($badDomain['ok'] === false, 'WP rejects detached sidecar with mismatched domain');

    $wrongFile = $tmpDir . DIRECTORY_SEPARATOR . 'other.pdf';
    file_put_contents($wrongFile, $pdfContent . "tampered\n");
    $badHash = SDPP_Validator::validate_detached_sidecar($record, $wrongFile, 'example.org', 'press1', $validTxt);
    assertTrue($badHash['ok'] === false, 'WP rejects detached sidecar whose bh does not match file bytes');

    $otherPub = random_bytes(2592);
    $otherPh = base64_encode(hash('sha512', $otherPub, true));
    $badKey = SDPP_Validator::validate_detached_sidecar($record, $origFile, 'example.org', 'press1', "v=SDPP1; a=mldsa87; ph={$otherPh}");
    assertTrue($badKey['ok'] === false, 'WP rejects detached sidecar signed with a key not matching published ph');

    // Embedded PDF check
    $signedPdf = $tmpDir . DIRECTORY_SEPARATOR . 'report-signed.pdf';
    $embeddedBytes = str_replace("startxref", "%SDPP-BEGIN\n%SDPP " . trim($record) . "\n%SDPP-END\nstartxref", $pdfContent);
    file_put_contents($signedPdf, $embeddedBytes);
    $okEmb = SDPP_Validator::validate_embedded_upload($origFile, $signedPdf, 'example.org', 'press1', $validTxt);
    assertTrue($okEmb['ok'] === true, 'WP accepts valid embedded PDF matching orig bh and published ph');

    $spoofPdf = $tmpDir . DIRECTORY_SEPARATOR . 'spoof.pdf';
    file_put_contents($spoofPdf, $pdfContent . str_repeat('X', 200));
    $badEmb = SDPP_Validator::validate_embedded_upload($origFile, $spoofPdf, 'example.org', 'press1', $validTxt);
    assertTrue($badEmb['ok'] === false, 'WP rejects uploaded file lacking a valid embedded SDPP record');

    // 3. Static assertions on Drupal/OJS/WP source invariants.
    $drupalForm = (string) file_get_contents(__DIR__ . '/../integrations/drupal/src/Form/SettingsForm.php');
    assertTrue(!preg_match('/#markup[^;]*<(?:input|button)\b/i', $drupalForm), 'Drupal SettingsForm has no raw <input> or <button> inside #markup');

    foreach ([
        __DIR__ . '/../integrations/wordpress/includes/class-sdpp-signer.php',
        __DIR__ . '/../integrations/drupal/src/Service/SdppSigner.php',
        __DIR__ . '/../integrations/ojs/SdppSigner.php',
    ] as $signerPath) {
        $src = (string) file_get_contents($signerPath);
        assertTrue(!str_contains($src, "'--output'"), basename($signerPath) . ' does not use nonexistent --output flag');
        assertTrue(str_contains($src, "'--out'") && str_contains($src, "'--json'"), basename($signerPath) . ' passes --out and --json to sdpp CLI');
    }

    $ojsJs = (string) file_get_contents(__DIR__ . '/../integrations/ojs/js/sdpp-admin.js');
    assertTrue(str_contains($ojsJs, '[name="'), 'OJS sdpp-admin.js queries FBV elements by [name=...]');
} finally {
    foreach (glob($tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($tmpDir);
}

if ($failures > 0) {
    fwrite(STDERR, "{$failures} test(s) failed.\n");
    exit(1);
}
echo "All PHP integration tests passed.\n";
