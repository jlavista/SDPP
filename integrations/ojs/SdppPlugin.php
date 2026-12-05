<?php

/**
 * @file plugins/generic/sdpp/SdppPlugin.php
 * Open Journal Systems (OJS 3.3 / 3.4) GenericPlugin for SDPP Provenance.
 *
 * - Serves /.well-known/sdpp/<selector>.{txt,pub} with exact text/plain + CORS headers.
 * - Automatically signs published PDF galleys (embedded ML-DSA + RFC 3161 timestamp)
 *   on Publication::publish when the standalone sdpp CLI is configured.
 * - Displays an SDPP verification notice on published article landing pages.
 */

declare(strict_types=1);

require_once(__DIR__ . '/SdppValidator.php');
require_once(__DIR__ . '/SdppSigner.php');
require_once(__DIR__ . '/SdppWellKnownHandler.php');

if (class_exists('PKP\plugins\GenericPlugin')) {
    class_alias('PKP\plugins\GenericPlugin', 'SdppBaseGenericPlugin');
} else {
    import('lib.pkp.classes.plugins.GenericPlugin');
    class_alias('GenericPlugin', 'SdppBaseGenericPlugin');
}

class SdppPlugin extends SdppBaseGenericPlugin {
    public function register($category, $path, $mainContextId = null): bool {
        $success = parent::register($category, $path, $mainContextId);
        if (!$success) {
            return false;
        }
        if ($this->getEnabled($mainContextId)) {
            $hookRegistry = class_exists('PKP\plugins\Hook') ? 'PKP\plugins\Hook' : 'HookRegistry';
            $hookRegistry::register('LoadHandler', [$this, 'handleWellKnownRequest']);
            $hookRegistry::register('Publication::publish', [$this, 'handlePublicationPublish']);
            $hookRegistry::register('Templates::Article::Details', [$this, 'renderArticleBadge']);
        }
        return true;
    }

    public function getDisplayName(): string {
        return __('plugins.generic.sdpp.displayName');
    }

    public function getDescription(): string {
        return __('plugins.generic.sdpp.description');
    }

    public function getActions($request, $actionArgs): array {
        $actions = parent::getActions($request, $actionArgs);
        if (!$this->getEnabled()) {
            return $actions;
        }
        $router = $request->getRouter();
        $linkActionClass = class_exists('PKP\linkAction\LinkAction') ? 'PKP\linkAction\LinkAction' : 'LinkAction';
        $ajaxModalClass = class_exists('PKP\linkAction\request\AjaxModal')
            ? 'PKP\linkAction\request\AjaxModal'
            : 'AjaxModal';
        array_unshift(
            $actions,
            new $linkActionClass(
                'settings',
                new $ajaxModalClass(
                    $router->url($request, null, null, 'manage', null, [
                        'verb'     => 'settings',
                        'plugin'   => $this->getName(),
                        'category' => 'generic',
                    ]),
                    $this->getDisplayName()
                ),
                __('manager.plugins.settings'),
                null
            )
        );
        return $actions;
    }

    public function manage($args, $request) {
        if ($request->getUserVar('verb') === 'settings') {
            require_once(__DIR__ . '/SdppSettingsForm.php');
            $context = $request->getContext();
            $contextId = $context ? (int) $context->getId() : 0;
            $form = new SdppSettingsForm($this, $contextId);
            $jsonClass = class_exists('PKP\core\JSONMessage') ? 'PKP\core\JSONMessage' : 'JSONMessage';

            if ($request->getUserVar('save')) {
                $form->readInputData();
                if ($form->validate()) {
                    $form->execute();
                    return new $jsonClass(true);
                }
            } else {
                $form->initData();
            }
            return new $jsonClass(true, $form->fetch($request));
        }
        return parent::manage($args, $request);
    }

    /**
     * Intercepts /.well-known/sdpp/<selector>.{txt,pub} requests routed into OJS.
     */
    public function handleWellKnownRequest(string $hookName, array $args): bool {
        $rawUri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
        $path = parse_url($rawUri, PHP_URL_PATH);
        if (!is_string($path) || !str_contains($path, '/.well-known/sdpp/')) {
            return false;
        }
        $pos = strpos($path, '/.well-known/sdpp/');
        $tail = substr($path, $pos + strlen('/.well-known/sdpp/'));
        if (!preg_match('/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.(txt|pub)$/', $tail, $m)) {
            return false;
        }

        $app = class_exists('APP\core\Application') ? \APP\core\Application::get() : \Application::get();
        $context = $app->getRequest()->getContext();
        $contextId = $context ? (int) $context->getId() : 0;
        SdppWellKnownHandler::serve($this, $contextId, $m[1], $m[2]);
        return true;
    }

    /**
     * Signs every published PDF galley in-place when an article version is published.
     */
    public function handlePublicationPublish(string $hookName, array $args): bool {
        $newPublication = $args[0] ?? null;
        $submission = $args[2] ?? null;
        if (!$newPublication || !$submission) {
            return false;
        }

        $contextId = (int) $submission->getData('contextId');
        if (!$this->getSetting($contextId, 'autoSign')) {
            return false;
        }
        $domain = (string) $this->getSetting($contextId, 'domain');
        $selector = (string) $this->getSetting($contextId, 'activeSelector');
        $timestamp = $this->getSetting($contextId, 'timestamp') !== false;
        $cliPath = (string) $this->getSetting($contextId, 'cliPath');

        $filesDir = class_exists('PKP\config\Config')
            ? (string) \PKP\config\Config::getVar('files', 'files_dir')
            : (string) \Config::getVar('files', 'files_dir');

        $galleys = $newPublication->getData('galleys') ?? [];
        foreach ($galleys as $galley) {
            if (!method_exists($galley, 'isPdfGalley') || !$galley->isPdfGalley()) {
                continue;
            }
            $file = method_exists($galley, 'getFile') ? $galley->getFile() : null;
            if (!$file) {
                continue;
            }
            $relPath = (string) $file->getData('path');
            if ($relPath === '') {
                continue;
            }
            $fullPath = rtrim($filesDir, '/\\') . DIRECTORY_SEPARATOR . ltrim($relPath, '/\\');
            $res = SdppSigner::signPdfInPlace($fullPath, $domain, $selector, $timestamp, $cliPath);
            if (!$res['ok']) {
                error_log('[SDPP OJS] Failed signing galley ' . basename($fullPath) . ': ' . $res['message']);
            }
        }
        return false;
    }

    /**
     * Renders a subtle SDPP provenance verification notice on published article pages.
     */
    public function renderArticleBadge(string $hookName, array $args): bool {
        $templateMgr = $args[1] ?? null;
        $output = &$args[2];
        if (!$templateMgr) {
            return false;
        }
        $app = class_exists('APP\core\Application') ? \APP\core\Application::get() : \Application::get();
        $context = $app->getRequest()->getContext();
        $contextId = $context ? (int) $context->getId() : 0;
        if ($this->getSetting($contextId, 'showBadge') === false) {
            return false;
        }
        $domain = (string) $this->getSetting($contextId, 'domain');
        $selector = (string) $this->getSetting($contextId, 'activeSelector');
        if ($domain === '' || $selector === '') {
            return false;
        }
        $templateMgr->assign([
            'sdppDomain'   => $domain,
            'sdppSelector' => $selector,
        ]);
        $output .= $templateMgr->fetch($this->getTemplateResource('articleBadge.tpl'));
        return false;
    }
}
