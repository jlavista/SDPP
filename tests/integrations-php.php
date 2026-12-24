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
