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
      'existingSelectors' => is_array($selectors) ? array_keys($selectors) : [],
    ];

    $form['wizard'] = [
      '#type' => 'details',
      '#title' => empty($current['txt'])
        ? $this->t('1. Generate a new ML-DSA-87 signing key in your browser')
        : $this->t('1. Generate a new ML-DSA-87 key (key rotation)'),
      '#open' => empty($current['txt']),
      '#description' => $this->t('Your private key (.pem) is created locally in your browser and downloaded to your computer — it is never sent to Drupal. The public .txt and .pub fields below are filled automatically so Drupal can serve /.well-known/sdpp/.'),
    ];
    $form['wizard']['wizard_box'] = [
      '#type' => 'container',
      '#attributes' => ['class' => ['sdpp-wizard-box']],
    ];
    $form['wizard']['wizard_box']['wiz_pass1_wrap'] = [
      '#type' => 'container',
      '#attributes' => ['class' => ['form-item']],
      'label' => [
        '#type' => 'html_tag',
        '#tag' => 'label',
        '#value' => $this->t('Passphrase to lock your .pem file'),
        '#attributes' => ['for' => 'sdpp-wiz-pass1'],
      ],
      'input' => [
        '#type' => 'html_tag',
        '#tag' => 'input',
        '#attributes' => [
          'type' => 'password',
          'id' => 'sdpp-wiz-pass1',
          'minlength' => 8,
          'autocomplete' => 'new-password',
          'placeholder' => 'At least 8 characters',
          'class' => ['form-text'],
        ],
      ],
    ];
    $form['wizard']['wizard_box']['wiz_pass2_wrap'] = [
      '#type' => 'container',
      '#attributes' => ['class' => ['form-item']],
      'label' => [
        '#type' => 'html_tag',
        '#tag' => 'label',
        '#value' => $this->t('Repeat passphrase'),
        '#attributes' => ['for' => 'sdpp-wiz-pass2'],
      ],
      'input' => [
        '#type' => 'html_tag',
        '#tag' => 'input',
        '#attributes' => [
          'type' => 'password',
          'id' => 'sdpp-wiz-pass2',
          'minlength' => 8,
          'autocomplete' => 'new-password',
          'placeholder' => 'Repeat passphrase',
          'class' => ['form-text'],
        ],
      ],
    ];
    $form['wizard']['wizard_box']['wiz_generate'] = [
      '#type' => 'html_tag',
      '#tag' => 'button',
      '#value' => $this->t('Create ML-DSA-87 key & fill fields below'),
      '#attributes' => [
        'type' => 'button',
        'id' => 'sdpp-wiz-generate',
        'class' => ['button', 'button--primary'],
      ],
      '#prefix' => '<p>',
      '#suffix' => '</p>',
    ];
    $form['wizard']['wizard_box']['wiz_status'] = [
      '#type' => 'container',
      '#attributes' => [
        'id' => 'sdpp-wiz-status',
        'class' => ['sdpp-status'],
        'aria-live' => 'polite',
      ],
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
      '#description' => $this->t('Short lowercase label (e.g. press1). Drupal will serve /.well-known/sdpp/&lt;selector&gt;.txt and .pub automatically. Use a fresh selector (e.g. press2) when rotating keys.'),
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
      '#type' => 'container',
      '#attributes' => ['class' => ['sdpp-check-box']],
    ];
    $form['dns_check']['check_box']['dns_note'] = [
      '#markup' => '<p>'
        . $this->t('Use DNSSEC if available. Choose a fresh selector. Click <strong>Save configuration</strong> and publish a <code>TXT</code> record named <code id="sdpp-dns-owner">@owner</code> with the exact key record above.', [
          '@owner' => $selector . '._sdpp.' . $domain,
        ])
        . '</p><p>'
        . $this->t('For unsigned DNS, request a witness capture and select both checks below. Three resolvers, the website record and a witness copy must agree before signing.')
        . '</p>',
    ];
    $form['dns_check']['check_box']['dns_hint'] = [
      '#type' => 'html_tag',
      '#tag' => 'p',
      '#value' => '',
      '#attributes' => ['id' => 'sdpp-dns-hint', 'class' => ['description']],
    ];
    $form['dns_check']['check_box']['check_witnesses'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Check the public record after three resolvers agree on unsigned DNS. Internet Archive and Arquivo.pt see your IP address and key URL.'),
      '#default_value' => TRUE,
      '#attributes' => ['id' => 'sdpp-check-witnesses'],
    ];
    $form['dns_check']['check_box']['check_site'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Fetch the website files (.txt and optional .pub).'),
      '#default_value' => FALSE,
      '#attributes' => ['id' => 'sdpp-check-site'],
    ];
    $form['dns_check']['check_box']['wiz_check'] = [
      '#type' => 'html_tag',
      '#tag' => 'button',
      '#value' => $this->t('Check domain setup'),
      '#attributes' => [
        'type' => 'button',
        'id' => 'sdpp-wiz-check',
        'class' => ['button'],
      ],
      '#prefix' => '<p>',
      '#suffix' => '</p>',
    ];
    $form['dns_check']['check_box']['check_status'] = [
      '#type' => 'container',
      '#attributes' => [
        'id' => 'sdpp-check-status',
        'class' => ['sdpp-status'],
        'aria-live' => 'polite',
      ],
    ];

    $form['signing'] = [
      '#type' => 'details',
      '#title' => $this->t('4. Automatic file signing (optional sdpp CLI)'),
      '#open' => TRUE,
      '#description' => $cliStatus['message'],
    ];
    $form['signing']['auto_sign'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Sign administrator uploads only after editorial approval via hook_sdpp_approved_for_signing_alter(). Never approve unreviewed uploads.'),
      '#default_value' => (bool) $config->get('auto_sign'),
    ];
    $form['signing']['embed'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Embed signatures inside supported formats (fall back to .sdpp sidecar otherwise)'),
      '#default_value' => (bool) $config->get('embed'),
    ];
    $form['signing']['timestamp'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Add DNSSEC evidence and an RFC 3161 timestamp'),
      '#description' => $this->t('Cloudflare receives the public selector name. Certum receives a hash and nonce, or DigiCert / Sectigo for a signature timestamp alone. No file or private key is sent.'),
      '#default_value' => (bool) $config->get('timestamp'),
    ];
    $form['signing']['cli_path'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Path to standalone sdpp binary'),
      '#default_value' => (string) $config->get('cli_path'),
      '#placeholder' => '/usr/local/bin/sdpp',
      '#description' => $this->t('Keep your private key out of Drupal config exports by defining $settings["sdpp_key_path"] and $settings["sdpp_key_passphrase"] in settings.php. The key file starts with the domain and selector it signs as (<code>SDPP-Domain: @domain</code> and <code>SDPP-Selector: @selector</code>); nothing is signed unless they are the domain and active selector above.', [
        '@domain' => $domain,
        '@selector' => $selector,
      ]),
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

    if ($txt !== '') {
      $existingSelectors = $this->config('sdpp.settings')->get('selectors');
      $existingTxt = (is_array($existingSelectors) && isset($existingSelectors[$selector]['txt']))
        ? trim((string) $existingSelectors[$selector]['txt'])
        : '';
      if ($existingTxt !== '' && !$this->validator->canUpdateKeyRecord($existingTxt, $txt)) {
        $form_state->setErrorByName(
          'active_selector',
          $this->t('Selector "@sel" is already published with a different key. Per SDPP rules, choose a new selector name (for example "@next") to rotate keys instead of replacing an existing selector.', [
            '@sel' => $selector,
            '@next' => $selector . '2',
          ])
        );
      }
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
      $revoking = $this->validator->isRevocationRecord($txt);
      $selectors[$selector] = ['txt' => $txt, 'pub' => $revoking ? '' : $pub];
    }

    $line = $selectors[$selector]['txt'] ?? '';
    if (!$this->validator->isValidKeyRecord($line) || $this->validator->isRevocationRecord($line) || strpos($line, '; na=') !== false) {
      $selector = (string) $config->get('active_selector');
      $line = $selectors[$selector]['txt'] ?? '';
      if (!$this->validator->isValidKeyRecord($line) || $this->validator->isRevocationRecord($line) || strpos($line, '; na=') !== false) {
        $selector = '';
      }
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
