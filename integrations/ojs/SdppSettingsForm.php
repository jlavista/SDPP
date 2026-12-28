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
    private array $validatedSelectors;
    private array $before;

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
        $active = (string) $this->plugin->getSetting($this->contextId, 'activeSelector');
        $selector = $active !== '' ? $active : 'journal1';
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
        $selector = trim((string) $this->getData('activeSelector'));
        $txt = (string) $this->getData('keyTxt');
        $pub = (string) $this->getData('keyPub');

        if (!SdppValidator::isValidDomain($domain)) {
            $this->addError('domain', 'Enter a valid journal domain (e.g. journal.example.org).');
        }
        if (!SdppValidator::isValidSelector($selector)) {
            $this->addError('activeSelector', 'Selector must use lowercase letters, digits, and hyphens.');
        }
        try {
            $selectors = (array) $this->plugin->getSetting($this->contextId, 'selectors');
            $this->before = [$this->plugin->getSetting($this->contextId, 'domain'),
                $this->plugin->getSetting($this->contextId, 'activeSelector'), $selectors];
            if ($txt !== '' || $pub !== '') {
                $selectors = SdppPublication::merge($selectors, $domain, $selector, $txt, $pub);
            }
            $this->plugin->domainEntries($domain, $this->contextId, $selectors);
            $this->validatedSelectors = $selectors;
        } catch (InvalidArgumentException $e) {
            $this->addError('keyTxt', $e->getMessage());
            return false;
        }
        return parent::validate($callHooks);
    }

    public function fetch($request, $template = null, $display = false) {
        $templateMgr = class_exists('APP\template\TemplateManager')
            ? \APP\template\TemplateManager::getManager($request)
            : \TemplateManager::getManager($request);
        $pluginUrl = rtrim($request->getBaseUrl(), '/') . '/' . ltrim($this->plugin->getPluginPath(), '/');
        $selectors = $this->plugin->getSetting($this->contextId, 'selectors');
        $existingSelectors = is_array($selectors) ? array_map('strval', array_keys($selectors)) : [];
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
        $db = class_exists('PKP\db\DAORegistry') ? \Illuminate\Support\Facades\DB::connection()
            : \Illuminate\Database\Capsule\Manager::connection();
        $db->transaction(function () use ($db): void {
            // All journals share a URL namespace. Lock the singleton even for a first publication with no settings row.
            if (!$db->table('site')->lockForUpdate()->first()) {
                throw new InvalidArgumentException('Cannot lock SDPP settings.');
            }
            $current = $this->plugin->currentSettings($this->contextId);
            if ($this->before !== [$current['domain'] ?? null, $current['activeSelector'] ?? null, (array) ($current['selectors'] ?? [])]) {
                throw new InvalidArgumentException('SDPP settings changed. Reload and check the published selectors.');
            }
            $journalIds = $db->table('plugin_settings')->where('plugin_name', strtolower($this->plugin->getName()))
                ->where('setting_name', 'selectors')->pluck('context_id')->all();
            $this->saveSettings($journalIds);
        });
        parent::execute(...$functionArgs);
    }

    private function saveSettings(array $journalIds): void {
        $domain = SdppValidator::normalizeDomain((string) $this->getData('domain'));
        $selector = trim((string) $this->getData('activeSelector'));
        $selectors = $this->validatedSelectors;
        $this->plugin->domainEntries($domain, $this->contextId, $selectors, $journalIds);
        if (!SdppValidator::isActiveKeyRecord(SdppPublication::dns($selectors, $domain, $selector))) {
            $selector = (string) $this->plugin->getSetting($this->contextId, 'activeSelector');
            if (!SdppValidator::isActiveKeyRecord(SdppPublication::dns($selectors, $domain, $selector))) {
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
    }
}
