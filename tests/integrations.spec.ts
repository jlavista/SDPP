import { expect, test } from '@playwright/test';

test.describe('Platform Integrations page (integrations.html)', () => {
  test('generates ML-DSA-87 key and ready-to-deploy Cloudflare Worker locally', async ({ page }) => {
    const errors: string[] = [];
    page.on('pageerror', (err) => errors.push(err.message));

    await page.goto('./integrations.html');
    await expect(page.getByRole('heading', { level: 1 })).toContainText('Ready-made platform integrations');

    // Fill domain, selector, and passphrase to generate a fresh ML-DSA-87 key & Worker.
    await page.fill('#cf-domain', 'news.example.org');
    await page.fill('#cf-selector', 'press2026');
    await page.fill('#cf-pass', 'strong-passphrase-123');
    await page.click('#cf-generate-btn');

    await expect(page.locator('#cf-output')).toBeVisible({ timeout: 20_000 });
    await expect(page.locator('#cf-pem-banner')).toBeVisible();
    await expect(page.locator('#cf-out-host')).toHaveText('press2026._sdpp.news');
    await expect(page.locator('#cf-out-route')).toHaveText('news.example.org/.well-known/sdpp/*');

    const txt = (await page.locator('#cf-out-txt').textContent()) ?? '';
    expect(txt).toMatch(/^v=SDPP1; a=mldsa87; ph=[A-Za-z0-9+/]{86}==$/);

    const workerCode = (await page.locator('#cf-out-worker').textContent()) ?? '';
    expect(workerCode).toContain('"press2026"');
    expect(workerCode).toContain(txt);
    expect(workerCode).toContain('export default');

    const cliCmd = (await page.locator('#cf-out-cli').textContent()) ?? '';
    expect(cliCmd).toContain("node setup-cloudflare.mjs --domain 'news.example.org' --selector 'press2026'");

    const pemHref = await page.locator('#cf-dl-pem').getAttribute('href');
    expect(pemHref).toMatch(/^blob:/);
    const workerHref = await page.locator('#cf-dl-worker').getAttribute('href');
    expect(workerHref).toMatch(/^blob:/);

    expect(errors).toEqual([]);
  });

  test('builds Cloudflare Worker from pasted existing key record without private key banner', async ({ page }) => {
    await page.goto('./integrations.html');
    await page.fill('#cf-domain', 'example.org');
    await page.fill('#cf-selector', 'key1');
    await page.locator('#cf-existing-details summary').click();

    const sampleTxt = 'v=SDPP1; a=mldsa87; ph=' + 'A'.repeat(86) + '==';
    await page.fill('#cf-txt', sampleTxt);
    await page.click('#cf-build-existing');

    await expect(page.locator('#cf-output')).toBeVisible();
    await expect(page.locator('#cf-pem-banner')).toBeHidden();
    await expect(page.locator('#cf-out-host')).toHaveText('key1._sdpp');
    await expect(page.locator('#cf-out-txt')).toHaveText(sampleTxt);
    await expect(page.locator('#cf-out-worker')).toContainText(sampleTxt);
  });

  test('serves all packaged integration downloads and SHA256SUMS cleanly', async ({ request }) => {
    const files = [
      './downloads/sdpp-wordpress-0.1.0.zip',
      './downloads/sdpp-cloudflare-0.1.0.zip',
      './downloads/sdpp-cloudflare-worker.js',
      './downloads/sdpp-drupal-0.1.0.tar.gz',
      './downloads/sdpp-ojs-0.1.0.tar.gz',
      './downloads/sdpp-integrations-0.1.0-SHA256SUMS.txt',
    ];
    for (const file of files) {
      const res = await request.get(file);
      expect(res.status(), `HTTP 200 for ${file}`).toBe(200);
      const body = await res.body();
      expect(body.length, `non-empty ${file}`).toBeGreaterThan(100);
    }
  });
});
