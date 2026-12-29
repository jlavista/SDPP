<?php
/** Additional CMS form stubs and interleavings for cms-signing.php. */
declare(strict_types=1);

namespace Drupal\Core\Config {
    class TypedConfigManagerInterface {}
    interface StorageInterface { public function read($name); }
    class Config {
        private array $values;
        public function __construct(private object $factory) { $this->values = $factory->values; }
        public function get() { return $this->values; }
        public function set($key, $value) { $this->values[$key] = $value; return $this; }
        public function save() { $this->factory->values = $this->values; }
    }
}
namespace Drupal\Core\Extension {
    class ModuleExtensionList {}
}
namespace Drupal\Core\Lock {
    class LockBackendInterface {
        public bool $held = false;
        public function acquire($name) {
            if ($this->held) return false;
            return $this->held = true;
        }
        public function release($name) { $this->held = false; }
    }
}
namespace Drupal\Core\Form {
    class FormStateInterface {
        public function __construct(private array $values) {}
        public function getValue($key) { return $this->values[$key] ?? null; }
        public function set($key, $value) { $this->values[$key] = $value; }
        public function get($key) { return $this->values[$key]; }
    }
    class ConfigFormBase {
        public array $errors = [];
        public function __construct(private object $factory, $typed) {}
        protected function config($name) { return $this->factory->get($name); }
        protected function configFactory() { return $this->factory; }
        protected function t($message) { return $message; }
        protected function messenger() { return $this; }
        public function addError($message) { $this->errors[] = $message; }
        public function validateForm(array &$form, FormStateInterface $state): void {}
        public function submitForm(array &$form, FormStateInterface $state): void {}
    }
}
namespace PKP\form {
    class Form {
        public array $data = [];
        public function __construct($template) {}
        public function addCheck($check) {}
        public function getData($key) { return $this->data[$key] ?? null; }
        public function validate($hooks = true): bool { return true; }
        public function execute(...$args): void {}
    }
}
namespace PKP\form\validation {
    class FormValidatorCSRF {}
    class FormValidatorPost {}
}
namespace Illuminate\Database\Capsule {
    class Manager {
        public static bool $locked = false;
        public static function connection() { return new self(); }
        public function transaction($run) {
            try { $run(); } finally { self::$locked = false; }
        }
        public function table($name) { return $this; }
        public function where($name, $value) { return $this; }
        public function pluck($field) { return $this; }
        public function all() { return [3, 4]; }
        public function lockForUpdate() { self::$locked = true; return $this; }
        public function first() { return new \stdClass(); }
    }
}
namespace {
    require_once $root . '/drupal/src/Form/SettingsForm.php';
    require_once $root . '/ojs/SdppSettingsForm.php';

    $vectors = json_decode(file_get_contents($root . '/../fixtures/sdpp-test-vectors-02.json'), true)['vectors'];
    $factory = new class implements \Drupal\Core\Config\ConfigFactoryInterface, \Drupal\Core\Config\StorageInterface {
        public array $values = [];
        private ?object $cached = null;
        public function reset($name) { $this->cached = null; }
        public function get($name) { return $this->cached ??= new \Drupal\Core\Config\Config($this); }
        public function read($name) { return $this->values; }
    };
    $lock = new \Drupal\Core\Lock\LockBackendInterface();
    $drupalValidator = new \Drupal\sdpp\Service\SdppValidator($factory);
    $form = new \Drupal\sdpp\Form\SettingsForm($factory, new \Drupal\Core\Config\TypedConfigManagerInterface(),
        $drupalValidator, new \Drupal\sdpp\Service\SdppSigner($factory, new FakeFileSystem(), new FakeLoggerFactory(), $drupalValidator),
        new \Drupal\Core\Extension\ModuleExtensionList(), $lock);
    $journal = new class extends SdppPlugin {
        public function getName() { return 'SdppPlugin'; }
        public function getTemplateResource($name) { return $name; }
        public function currentSettings(int $id): array {
            if (!\Illuminate\Database\Capsule\Manager::$locked) throw new RuntimeException('Unlocked journal settings read');
            return $this->settings[$id] ?? [];
        }
    };
    $markup = $states = $forms = [];
    foreach (array_slice($vectors, 0, 2) as $i => $vector) {
        $states[$i] = new \Drupal\Core\Form\FormStateInterface(['domain' => $vector['domain'], 'active_selector' => 'key1',
            'key_json' => str_replace('"key2"', '"key1"', $vector['https_body'])]);
        $form->validateForm($markup, $states[$i]);
        $forms[$i] = new SdppSettingsForm($journal, 3);
        $forms[$i]->data = ['domain' => $vector['domain'], 'activeSelector' => 'key1', 'keyJson' => $states[$i]->getValue('key_json')];
        check($forms[$i]->validate(), "OJS publication $i validates before either save");
    }
    $form->submitForm($markup, $states[0]);
    $form->submitForm($markup, $states[1]);
    check(!$lock->held && count($form->errors) === 1 && $factory->values['selectors']['key1']['ph'] === $vectors[0]['key_fingerprint_base64'],
        'Drupal reloads stale validated settings under lock and preserves the winning publication');
    $lock->held = true;
    $form->submitForm($markup, $states[1]);
    check($lock->held && count($form->errors) === 2, 'Drupal refuses a competing writer without releasing its lock');

    $otherJournal = new SdppSettingsForm($journal, 4);
    $otherJournal->data = $forms[0]->data;
    check($otherJournal->validate(), 'A second journal validates before the first journal saves');
    $forms[0]->execute();
    foreach ([$forms[1], $otherJournal] as $stale) {
        try {
            $stale->execute();
            check(false, 'Stale OJS writer unexpectedly succeeded');
        } catch (InvalidArgumentException $e) {
            check(!$journal->getSetting(4, 'selectors') &&
                $journal->getSetting(3, 'selectors')['key1']['ph'] === $vectors[0]['key_fingerprint_base64'],
                'OJS rechecks journal and shared-host bindings before writing');
        }
    }
}
