<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

$xmlPath   = $argv[1] ?? 'coverage/crap/crap.xml';
$threshold = (float) ($argv[2] ?? 15.0);

if (!is_file($xmlPath)) {
    fwrite(STDERR, "Error: Crap4j XML file not found at '{$xmlPath}'\n");
    exit(1);
}

$xml = simplexml_load_file($xmlPath);
if ($xml === false || !isset($xml->methods->method)) {
    fwrite(STDERR, "Error: Failed to parse XML or no <methods> found in '{$xmlPath}'\n");
    exit(1);
}

$rootDir = realpath(__DIR__ . '/..') . DIRECTORY_SEPARATOR;
$targets = [];

foreach ($xml->methods->method as $methodNode) {
    $crap = (float) $methodNode->crap;
    if ($crap < $threshold) {
        continue;
    }

    $namespace  = trim((string) $methodNode->package);
    $className  = trim((string) $methodNode->className);
    $methodName = trim((string) $methodNode->methodName);

    $fqcn = ($namespace !== '' && $namespace !== 'global')
        ? "{$namespace}\\{$className}"
        : $className;

    $file = null;
    $line = null;

    if (class_exists($fqcn) || trait_exists($fqcn)) {
        $refClass = new ReflectionClass($fqcn);
        $rawFile  = $refClass->getFileName();
        if ($rawFile !== false) {
            $file = str_starts_with($rawFile, $rootDir)
                ? substr($rawFile, strlen($rootDir))
                : $rawFile;
        }
        if ($refClass->hasMethod($methodName)) {
            $line = $refClass->getMethod($methodName)->getStartLine();
        }
    }

    $targets[] = [
        'crap'       => $crap,
        'complexity' => (int) $methodNode->complexity,
        'coverage'   => (float) $methodNode->coverage,
        'file'       => $file,
        'line'       => $line,
        'class'      => $fqcn,
        'method'     => $methodName,
    ];
}

usort($targets, static fn(array $a, array $b): int => $b['crap'] <=> $a['crap']);

echo json_encode($targets, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
