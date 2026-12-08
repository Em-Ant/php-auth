<?php

declare(strict_types=1);

namespace AuthServer\Tests\Integration;

use AuthServer\Tests\Support\TempDirTrait;
use AuthServer\Tests\Support\TestAppFactory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Slim\Psr7\Factory\ServerRequestFactory;

use function AuthServer\getGuid;

class GuiRouteTest extends TestCase
{
    use TempDirTrait;

    private const INDEX = '<!doctype html><title>Admin GUI</title>';

    private static \Slim\App $app;
    private static string $root;

    public static function setUpBeforeClass(): void
    {
        self::$root = sys_get_temp_dir() . '/auth-gui-' . getGuid();
        mkdir(self::$root . '/assets', 0755, true);
        file_put_contents(self::$root . '/index.html', self::INDEX);
        file_put_contents(self::$root . '/config.json', '{"app":{"apiHome":"x"}}');
        file_put_contents(self::$root . '/assets/index-abc123.js', 'console.log(1)');

        self::$app = TestAppFactory::createApp(['gui_root' => self::$root]);
    }

    public static function tearDownAfterClass(): void
    {
        self::removeDir(self::$root);
    }

    private function get(string $path): ResponseInterface
    {
        $request = (new ServerRequestFactory())->createServerRequest('GET', $path);

        return self::$app->handle($request);
    }

    private function assertOk(string $path, string $contentType): ResponseInterface
    {
        $response = $this->get($path);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString($contentType, $response->getHeaderLine('Content-Type'));

        return $response;
    }

    public function testServesIndexAtRouteRoot(): void
    {
        $response = $this->assertOk('/admin/gui', 'text/html');

        $this->assertSame(self::INDEX, (string) $response->getBody());
    }

    public function testServesIndexWithTrailingSlash(): void
    {
        $response = $this->assertOk('/admin/gui/', 'text/html');

        $this->assertSame(self::INDEX, (string) $response->getBody());
    }

    public function testServesAssetWithMimeAndImmutableCache(): void
    {
        $response = $this->assertOk('/admin/gui/assets/index-abc123.js', 'text/javascript');

        $this->assertStringContainsString('immutable', $response->getHeaderLine('Cache-Control'));
        $this->assertSame('console.log(1)', (string) $response->getBody());
    }

    public function testServesConfigWithoutCaching(): void
    {
        $response = $this->assertOk('/admin/gui/config.json', 'application/json');

        $this->assertSame('no-cache', $response->getHeaderLine('Cache-Control'));
    }

    public function testDeepLinkFallsBackToIndex(): void
    {
        $response = $this->assertOk('/admin/gui/adc8cc40/clients', 'text/html');

        $this->assertSame(self::INDEX, (string) $response->getBody());
    }

    public function testMissingAssetIsNotFound(): void
    {
        $response = $this->get('/admin/gui/assets/missing.js');

        $this->assertSame(404, $response->getStatusCode());
    }
}
