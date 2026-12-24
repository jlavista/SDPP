<?php

/**
 * @file plugins/generic/sdpp/SdppSettingsForm.php
 * Journal plugin settings form with built-in browser ML-DSA key generator and live DNS checker.
 */

declare(strict_types=1);

if (class_exists('PKP\form\Form')) {
    class_alias('PKP\form\Form', 'SdppBaseForm');
} else {
    import('lib.pkp.classes.form.Form');
    class_alias('Form', 'SdppBaseForm');
}

class SdppSettingsForm extends SdppBaseForm {
    private SdppPlugin $plugin;
    private int $contextId;

    public function __construct(SdppPlugin $plugin, int $contextId) {
        $this->plugin = $plugin;
        $this->contextId = $contextId;
        parent::__construct($plugin->getTemplateResource('settingsForm.tpl'));
        if (class_exists('PKP\form\validation\FormValidatorCSRF')) {
            $this->addCheck(new \PKP\form\validation\FormValidatorPost($this));
            $this->addCheck(new \PKP\form\validation\FormValidatorCSRF($this));
        } else {
            import('lib.pkp.classes.form.validation.FormValidatorPost');
            import('lib.pkp.classes.form.validation.FormValidatorCSRF');
            $this->addCheck(new FormValidatorPost($this));
            $this->addCheck(new FormValidatorCSRF($this));
        }
    }

    public function initData(): void {
        $domain = (string) $this->plugin->getSetting($this->contextId, 'domain');
        if ($domain === '' && !empty($_SERVER['HTTP_HOST'])) {
            $domain = SdppValidator::normalizeDomain((string) $_SERVER['HTTP_HOST']);
        }
        $selector = (string) ($this->plugin->getSetting($this->contextId, 'activeSelector') ?: 'journal1');
        $selectors = $this->plugin->getSetting($this->contextId, 'selectors');
        $entry = (is_array($selectors) && isset($selectors[$selector]) && is_array($selectors[$selector]))
            ? $selectors[$selector]
            : ['txt' => '', 'pub' => ''];

        $this->setData('domain', $domain);
        $this->setData('activeSelector', $selector);
        $this->setData('keyTxt', (string) ($entry['txt'] ?? ''));
        $this->setData('keyPub', (string) ($entry['pub'] ?? ''));
        $this->setData('autoSign', (bool) $this->plugin->getSetting($this->contextId, 'autoSign'));
        $this->setData('timestamp', $this->plugin->getSetting($this->contextId, 'timestamp') !== false);
        $this->setData('showBadge', $this->plugin->getSetting($this->contextId, 'showBadge') !== false);
        $this->setData('cliPath', (string) $this->plugin->getSetting($this->contextId, 'cliPath'));
    }

    public function readInputData(): void {
        $this->readUserVars([
            'domain',
            'activeSelector',
            'keyTxt',
            'keyPub',
            'autoSign',
            'timestamp',
            'showBadge',
            'cliPath',
        ]);
    }

    public function validate($callHooks = true): bool {
        $domain = SdppValidator::normalizeDomain((string) $this->getData('domain'));
        $selector = strtolower(trim((string) $this->getData('activeSelector')));
        $txt = trim((string) $this->getData('keyTxt'));
        $pub = trim((string) $this->getData('keyPub'));

        if (!SdppValidator::isValidDomain($domain)) {
            $this->addError('domain', 'Enter a valid journal domain (e.g. journal.example.org).');
        }
        if (!SdppValidator::isValidSelector($selector)) {
            $this->addError('activeSelector', 'Selector must use lowercase letters, digits, and hyphens.');
        }
        if ($txt !== '' && !SdppValidator::isValidKeyRecord($txt)) {
            $this->addError('keyTxt', 'Key record must match "v=SDPP1; a=mldsa87|mldsa65; ph=...".');
        }
        if ($pub !== '' && !SdppValidator::isValidPublicKey($pub)) {
            $this->addError('keyPub', 'Public key must be a valid Base64 ML-DSA public key.');
        }

        if ($txt !== '') {
            $existingSelectors = $this->plugin->getSetting($this->contextId, 'selectors');
            $existingTxt = (is_array($existingSelectors) && isset($existingSelectors[$selector]['txt']))
                ? trim((string) $existingSelectors[$selector]['txt'])
                : '';
            if ($existingTxt !== '' && !SdppValidator::canUpdateKeyRecord($existingTxt, $txt)) {
                $this->addError(
                    'activeSelector',
                    'Selector "' . $selector . '" is already published with a different key. Choose a new selector name (for example "' . $selector . '2") to rotate keys.'
                );
            }
        }
        return parent::validate($callHooks);
    }

    public function fetch($request, $template = null, $display = false) {
        $templateMgr = class_exists('APP\template\TemplateManager')
            ? \APP\template\TemplateManager::getManager($request)
            : \TemplateManager::getManager($request);
        $pluginUrl = rtrim($request->getBaseUrl(), '/') . '/' . ltrim($this->plugin->getPluginPath(), '/');
        $selectors = $this->plugin->getSetting($this->contextId, 'selectors');
        $existingSelectors = is_array($selectors) ? array_keys($selectors) : [];
        $identity = $this->plugin->signingIdentity($this->contextId);
        $templateMgr->assign([
            'pluginName'            => $this->plugin->getName(),
            'browserMod'            => $pluginUrl . '/js/sdpp-browser.js',
            'adminScript'           => $pluginUrl . '/js/sdpp-admin.js',
            'cliStatus'             => SdppSigner::getStatus($identity['domain'], $identity['selector'], $identity['keyRecord'],
                (string) $this->getData('cliPath')),
            'existingSelectorsJson' => json_encode($existingSelectors, JSON_UNESCAPED_SLASHES) ?: '[]',
        ]);
        return parent::fetch($request, $template, $display);
    }

    public function execute(...$functionArgs): void {
        $domain = SdppValidator::normalizeDomain((string) $this->getData('domain'));
        $selector = strtolower(trim((string) $this->getData('activeSelector')));
        $txt = trim((string) $this->getData('keyTxt'));
        $pub = trim((string) $this->getData('keyPub'));

        $selectors = $this->plugin->getSetting($this->contextId, 'selectors');
        if (!is_array($selectors)) {
            $selectors = [];
        }
        if ($txt !== '') {
            $revoking = SdppValidator::isRevocationRecord($txt);
            $selectors[$selector] = ['txt' => $txt, 'pub' => $revoking ? '' : $pub];
        }

        $line = $selectors[$selector]['txt'] ?? '';
        if (!SdppValidator::isValidKeyRecord($line) || SdppValidator::isRevocationRecord($line) || strpos($line, '; na=') !== false) {
            $selector = (string) $this->plugin->getSetting($this->contextId, 'activeSelector');
            $line = $selectors[$selector]['txt'] ?? '';
            if (!SdppValidator::isValidKeyRecord($line) || SdppValidator::isRevocationRecord($line) || strpos($line, '; na=') !== false) {
                $selector = '';
            }
        }
        $this->plugin->updateSetting($this->contextId, 'domain', $domain, 'string');
        $this->plugin->updateSetting($this->contextId, 'activeSelector', $selector, 'string');
        $this->plugin->updateSetting($this->contextId, 'selectors', $selectors, 'object');
        $this->plugin->updateSetting($this->contextId, 'autoSign', (bool) $this->getData('autoSign'), 'bool');
        $this->plugin->updateSetting($this->contextId, 'timestamp', (bool) $this->getData('timestamp'), 'bool');
        $this->plugin->updateSetting($this->contextId, 'showBadge', (bool) $this->getData('showBadge'), 'bool');
        $this->plugin->updateSetting($this->contextId, 'cliPath', trim((string) $this->getData('cliPath')), 'string');

        parent::execute(...$functionArgs);
    }
}
