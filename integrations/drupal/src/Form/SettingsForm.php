<?php

declare(strict_types=1);

namespace Drupal\sdpp\Form;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Config\TypedConfigManagerInterface;
use Drupal\Core\Extension\ModuleExtensionList;
use Drupal\Core\Form\ConfigFormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\sdpp\Service\SdppSigner;
use Drupal\sdpp\Service\SdppValidator;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Guided setup and configuration form for SDPP Provenance (/admin/config/services/sdpp).
 */
final class SettingsForm extends ConfigFormBase {
  public function __construct(
    ConfigFactoryInterface $config_factory,
    TypedConfigManagerInterface $typed_config_manager,
    private readonly SdppValidator $validator,
    private readonly SdppSigner $signer,
    private readonly ModuleExtensionList $moduleList,
  ) {
    parent::__construct($config_factory, $typed_config_manager);
  }

  public static function create(ContainerInterface $container): self {
    return new self(
      $container->get('config.factory'),
      $container->get('config.typed'),
      $container->get('sdpp.validator'),
      $container->get('sdpp.signer'),
      $container->get('extension.list.module'),
    );
  }

  public function getFormId(): string {
    return 'sdpp_settings_form';
  }

  protected function getEditableConfigNames(): array {
    return ['sdpp.settings'];
  }

  public function buildForm(array $form, FormStateInterface $form_state): array {
    $config = $this->config('sdpp.settings');
    $requestHost = \Drupal::request()->getHost();
    $domain = (string) ($config->get('domain') ?: $this->validator->normalizeDomain($requestHost));
    $selector = (string) ($config->get('active_selector') ?: 'press1');
    $selectors = $config->get('selectors');
    $current = (is_array($selectors) && isset($selectors[$selector]) && is_array($selectors[$selector]))
      ? $selectors[$selector]
      : ['txt' => '', 'pub' => ''];
    $cliStatus = $this->signer->getStatus();

    $form['#attached']['library'][] = 'sdpp/admin_wizard';
    $form['#attached']['drupalSettings']['sdpp'] = [
      'browserMod' => '/' . $this->moduleList->getPath('sdpp') . '/js/sdpp-browser.js',
    ];

    $form['wizard'] = [
      '#type' => 'details',
      '#title' => $this->t('1. Generate a new ML-DSA-87 signing key in your browser'),
      '#open' => empty($current['txt']),
      '#description' => $this->t('Your private key (.pem) is created locally in your browser and downloaded to your computer — it is never sent to Drupal. The public .txt and .pub fields below are filled automatically so Drupal can serve /.well-known/sdpp/.'),
    ];
    $form['wizard']['wizard_box'] = [
      '#markup' => '<div class="sdpp-wizard-box">'
        . '<label>Passphrase to lock your .pem file: <input type="password" id="sdpp-wiz-pass1" minlength="8" autocomplete="new-password" placeholder="At least 8 characters"></label>'
        . '<label>Repeat passphrase: <input type="password" id="sdpp-wiz-pass2" minlength="8" autocomplete="new-password" placeholder="Repeat passphrase"></label>'
        . '<p><button type="button" class="button button--primary" id="sdpp-wiz-generate">Create ML-DSA-87 key &amp; fill fields below</button></p>'
        . '<div id="sdpp-wiz-status" class="sdpp-status" aria-live="polite"></div>'
        . '</div>',
    ];

    $form['identity'] = [
      '#type' => 'details',
      '#title' => $this->t('2. Domain & /.well-known/sdpp/ key record'),
      '#open' => TRUE,
    ];
    $form['identity']['domain'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Domain'),
      '#default_value' => $domain,
      '#required' => TRUE,
      '#attributes' => ['id' => 'sdpp-field-domain'],
    ];
    $form['identity']['active_selector'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Active key selector'),
      '#default_value' => $selector,
      '#required' => TRUE,
      '#description' => $this->t('Short lowercase label (e.g. press1). Drupal will serve /.well-known/sdpp/&lt;selector&gt;.txt and .pub automatically.'),
      '#attributes' => ['id' => 'sdpp-field-selector'],
    ];
    $form['identity']['key_txt'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Key record (.txt — also publish as DNS TXT)'),
      '#default_value' => (string) ($current['txt'] ?? ''),
      '#maxlength' => 256,
      '#description' => $this->t('Format: v=SDPP1; a=mldsa87; ph=... Publish this exact line in DNS at &lt;selector&gt;._sdpp.&lt;domain&gt;.'),
      '#attributes' => ['id' => 'sdpp-field-txt'],
    ];
    $form['identity']['key_pub'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Optional Base64 public key (.pub)'),
      '#default_value' => (string) ($current['pub'] ?? ''),
      '#rows' => 3,
      '#attributes' => ['id' => 'sdpp-field-pub'],
    ];

    $form['dns_check'] = [
      '#type' => 'details',
      '#title' => $this->t('3. Copy DNS record & verify live'),
      '#open' => TRUE,
    ];
    $form['dns_check']['check_box'] = [
      '#markup' => '<div class="sdpp-check-box">'
        . '<p>Publish a <code>TXT</code> record named <code id="sdpp-dns-owner">' . htmlspecialchars($selector . '._sdpp.' . $domain, ENT_QUOTES) . '</code> with the exact key record above, save this form, then verify live:</p>'
        . '<p><button type="button" class="button" id="sdpp-wiz-check">Check DNS &amp; HTTPS live now</button></p>'
        . '<div id="sdpp-check-status" class="sdpp-status" aria-live="polite"></div>'
        . '</div>',
    ];

    $form['signing'] = [
      '#type' => 'details',
      '#title' => $this->t('4. Automatic file signing (optional sdpp CLI)'),
      '#open' => TRUE,
      '#description' => $cliStatus['message'],
    ];
    $form['signing']['auto_sign'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Automatically sign uploaded public files (PDF, PNG, JPEG, WebP, DOCX, MP4, etc.)'),
      '#default_value' => (bool) $config->get('auto_sign'),
    ];
    $form['signing']['embed'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Embed signatures inside supported formats (fall back to .sdpp sidecar otherwise)'),
      '#default_value' => (bool) $config->get('embed'),
    ];
    $form['signing']['timestamp'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Add RFC 3161 trusted timestamps (DigiCert / Sectigo)'),
      '#default_value' => (bool) $config->get('timestamp'),
    ];
    $form['signing']['cli_path'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Path to standalone sdpp binary'),
      '#default_value' => (string) $config->get('cli_path'),
      '#placeholder' => '/usr/local/bin/sdpp',
      '#description' => $this->t('Keep your private key out of Drupal config exports by defining $settings["sdpp_key_path"] and $settings["sdpp_key_passphrase"] in settings.php.'),
    ];

    return parent::buildForm($form, $form_state);
  }

  public function validateForm(array &$form, FormStateInterface $form_state): void {
    $domain = $this->validator->normalizeDomain((string) $form_state->getValue('domain'));
    $selector = strtolower(trim((string) $form_state->getValue('active_selector')));
    $txt = trim((string) $form_state->getValue('key_txt'));
    $pub = trim((string) $form_state->getValue('key_pub'));

    if (!$this->validator->isValidDomain($domain)) {
      $form_state->setErrorByName('domain', $this->t('Enter a valid domain name (e.g. example.org).'));
    }
    if (!$this->validator->isValidSelector($selector)) {
      $form_state->setErrorByName('active_selector', $this->t('Selector must use lowercase letters, digits, and hyphens.'));
    }
    if ($txt !== '' && !$this->validator->isValidKeyRecord($txt)) {
      $form_state->setErrorByName('key_txt', $this->t('Key record must match "v=SDPP1; a=mldsa87|mldsa65; ph=...".'));
    }
    if ($pub !== '' && !$this->validator->isValidPublicKey($pub)) {
      $form_state->setErrorByName('key_pub', $this->t('Public key must be a valid Base64 ML-DSA public key.'));
    }
    parent::validateForm($form, $form_state);
  }

  public function submitForm(array &$form, FormStateInterface $form_state): void {
    $config = $this->config('sdpp.settings');
    $domain = $this->validator->normalizeDomain((string) $form_state->getValue('domain'));
    $selector = strtolower(trim((string) $form_state->getValue('active_selector')));
    $txt = trim((string) $form_state->getValue('key_txt'));
    $pub = trim((string) $form_state->getValue('key_pub'));

    $selectors = $config->get('selectors');
    if (!is_array($selectors)) {
      $selectors = [];
    }
    if ($txt !== '') {
      $selectors[$selector] = ['txt' => $txt, 'pub' => $pub];
    }

    $config
      ->set('domain', $domain)
      ->set('active_selector', $selector)
      ->set('selectors', $selectors)
      ->set('auto_sign', (bool) $form_state->getValue('auto_sign'))
      ->set('embed', (bool) $form_state->getValue('embed'))
      ->set('timestamp', (bool) $form_state->getValue('timestamp'))
      ->set('cli_path', trim((string) $form_state->getValue('cli_path')))
      ->save();

    parent::submitForm($form, $form_state);
  }
}
