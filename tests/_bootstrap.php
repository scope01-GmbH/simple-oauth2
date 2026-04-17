<?php declare(strict_types=1);

require_once __DIR__ . '/../../../../../../vendor/autoload.php';

spl_autoload_register(static function (string $class): void {
    $prefix = 'Scop\\SimpleOAuth2\\';
    if (str_starts_with($class, $prefix) === false) {
        return;
    }

    $relativeClass = substr($class, strlen($prefix));
    $file = __DIR__ . '/../src/' . str_replace('\\', '/', $relativeClass) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});
