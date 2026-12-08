<?php

declare(strict_types=1);

namespace AuthServer\Controllers;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Serves the prebuilt admin SPA (the `gui_admin/` folder) behind `/admin/gui`.
 *
 * The SPA is a static bundle with client-side routing: real files are streamed
 * with a MIME whitelist, while an extension-less path falls back to index.html
 * so deep links survive a reload. Registering it as a Slim route (rather than
 * including a file, as with Adminer) lets middleware gate it later — an IP
 * allow-list or a key header.
 */
final class GuiController
{
    private const INDEX = 'index.html';

    /** Content-Type by extension. Anything unlisted falls back to a download. */
    private const CONTENT_TYPES = [
        'html' => 'text/html; charset=utf-8',
        'js' => 'text/javascript; charset=utf-8',
        'mjs' => 'text/javascript; charset=utf-8',
        'css' => 'text/css; charset=utf-8',
        'json' => 'application/json; charset=utf-8',
        'map' => 'application/json; charset=utf-8',
        'svg' => 'image/svg+xml',
        'ico' => 'image/x-icon',
        'png' => 'image/png',
        'webp' => 'image/webp',
        'woff2' => 'font/woff2',
        'txt' => 'text/plain; charset=utf-8',
    ];

    private const IMMUTABLE = 'public, max-age=31536000, immutable';

    public function __construct(private readonly string $root)
    {
    }

    public function serve(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $file = $this->resolve((string) $request->getAttribute('path', ''));

        if ($file === null) {
            return $response->withStatus(404);
        }

        $body = file_get_contents($file);

        if ($body === false) {
            return $response->withStatus(404);
        }

        $response->getBody()->write($body);

        return $response
            ->withHeader('Content-Type', $this->contentType($file))
            ->withHeader('Cache-Control', $this->cacheControl($file));
    }

    /**
     * Maps a request path to a file inside the bundle, or null when nothing
     * should be served. Missing files with an extension are real 404s; an
     * extension-less path is a client-side route and falls back to the index.
     */
    private function resolve(string $path): ?string
    {
        $root = realpath($this->root);

        if ($root === false) {
            return null;
        }

        $target = $path === '' || str_ends_with($path, '/') ? self::INDEX : $path;

        return $this->existingFile($root, $target) ?? $this->indexFallback($root, $target);
    }

    private function existingFile(string $root, string $target): ?string
    {
        $file = realpath($root . '/' . $target);

        if ($file === false || !is_file($file) || !str_starts_with($file, $root . DIRECTORY_SEPARATOR)) {
            return null;
        }

        return $file;
    }

    private function indexFallback(string $root, string $target): ?string
    {
        if (pathinfo($target, PATHINFO_EXTENSION) !== '') {
            return null;
        }

        return $this->indexFile($root);
    }

    private function indexFile(string $root): ?string
    {
        $index = $root . DIRECTORY_SEPARATOR . self::INDEX;

        return is_file($index) ? $index : null;
    }

    private function contentType(string $file): string
    {
        $extension = strtolower(pathinfo($file, PATHINFO_EXTENSION));

        return self::CONTENT_TYPES[$extension] ?? 'application/octet-stream';
    }

    private function cacheControl(string $file): string
    {
        return str_contains($file, DIRECTORY_SEPARATOR . 'assets' . DIRECTORY_SEPARATOR)
            ? self::IMMUTABLE
            : 'no-cache';
    }
}
