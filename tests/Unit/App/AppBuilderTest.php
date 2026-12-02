<?php

declare(strict_types=1);

namespace AuthServer\Tests\Unit\App;

use AuthServer\App\AppBuilder;
use AuthServer\Middleware\RateLimitingMiddleware;
use AuthServer\Services\RateLimiter;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;

class AppBuilderTest extends TestCase
{
    private function invokePrivateStatic(string $method, array $args): mixed
    {
        $reflection = new \ReflectionMethod(AppBuilder::class, $method);
        return $reflection->invoke(null, ...$args);
    }

    public function testParseTrustedProxiesEmptyConfigReturnsEmptyArray(): void
    {
        $result = $this->invokePrivateStatic('parseTrustedProxies', [[]]);
        self::assertSame([], $result);
    }

    public function testParseTrustedProxiesMissingKeyReturnsEmptyArray(): void
    {
        $result = $this->invokePrivateStatic('parseTrustedProxies', [['ip_source' => 'remote_addr']]);
        self::assertSame([], $result);
    }

    public function testParseTrustedProxiesSingleProxy(): void
    {
        $result = $this->invokePrivateStatic('parseTrustedProxies', [['trusted_proxies' => '10.0.0.1']]);
        self::assertSame(['10.0.0.1'], $result);
    }

    public function testParseTrustedProxiesMultipleProxiesWithSpaces(): void
    {
        $result = $this->invokePrivateStatic('parseTrustedProxies', [['trusted_proxies' => '10.0.0.1, 10.0.0.2 ,10.0.0.3']]);
        self::assertSame(['10.0.0.1', '10.0.0.2', '10.0.0.3'], $result);
    }

    private function containerWithRateLimitingConfig(array $config): ContainerInterface
    {
        $container = $this->createMock(ContainerInterface::class);
        $container->method('get')->willReturnMap([
            ['rate_limiting', $config],
            [RateLimiter::class, new RateLimiter(new \PDO('sqlite::memory:'))],
        ]);
        return $container;
    }

    public function testRateLimitMiddlewareWithNoLimitsReturnsMiddleware(): void
    {
        $middleware = $this->invokePrivateStatic('rateLimitMiddleware', [$this->containerWithRateLimitingConfig([])]);
        self::assertInstanceOf(RateLimitingMiddleware::class, $middleware);
    }

    public function testRateLimitMiddlewareWithAuthenticateLimitReturnsMiddleware(): void
    {
        $middleware = $this->invokePrivateStatic('rateLimitMiddleware', [$this->containerWithRateLimitingConfig([
            'authenticate_limit' => 10,
            'authenticate_window' => 120,
            'ip_source' => 'remote_addr',
        ])]);
        self::assertInstanceOf(RateLimitingMiddleware::class, $middleware);
    }

    public function testRateLimitMiddlewareWithTokenLimitReturnsMiddleware(): void
    {
        $middleware = $this->invokePrivateStatic('rateLimitMiddleware', [$this->containerWithRateLimitingConfig([
            'token_limit' => 5,
            'token_window' => 30,
            'ip_source' => 'remote_addr',
        ])]);
        self::assertInstanceOf(RateLimitingMiddleware::class, $middleware);
    }

    public function testRateLimitMiddlewareWithTrustedProxiesReturnsMiddleware(): void
    {
        $middleware = $this->invokePrivateStatic('rateLimitMiddleware', [$this->containerWithRateLimitingConfig([
            'trusted_proxies' => '10.0.0.1, 10.0.0.2',
            'ip_source' => 'x_forwarded_for',
        ])]);
        self::assertInstanceOf(RateLimitingMiddleware::class, $middleware);
    }
}
