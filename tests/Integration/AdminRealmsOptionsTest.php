<?php

declare(strict_types=1);

namespace AuthServer\Tests\Integration;

use AuthServer\Tests\Support\AdminAppTestCase;

class AdminRealmsOptionsTest extends AdminAppTestCase
{
    public function testOptionsReturnsEveryRealmAsIdAndNameSortedByName(): void
    {
        $data = $this->assertStatus(200, $this->adminRequest('GET', '/admin/realms/options'));

        self::assertArrayHasKey('items', $data);
        self::assertArrayHasKey('total', $data);
        self::assertArrayNotHasKey('limit', $data);
        self::assertArrayNotHasKey('offset', $data);
        self::assertSame(count($data['items']), $data['total']);

        $names = array_column($data['items'], 'name');
        $sorted = $names;
        sort($sorted);
        self::assertSame($sorted, $names, 'options must be ordered by name');
        self::assertContains('web', $names);
        self::assertContains('test', $names);
        self::assertContains('admin', $names);

        foreach ($data['items'] as $item) {
            self::assertSame(['id', 'name'], array_keys($item));
        }
    }

    public function testOptionsIgnoresPaginationParams(): void
    {
        $plain = $this->assertStatus(200, $this->adminRequest('GET', '/admin/realms/options'));
        $paged = $this->assertStatus(200, $this->adminRequest('GET', '/admin/realms/options', [], [
            'limit' => 1,
            'offset' => 1,
        ]));

        self::assertSame($plain, $paged, 'options is unpaginated and ignores limit/offset');
    }

    public function testOptionsRequiresAuthentication(): void
    {
        $this->assertStatus(401, $this->createRequest('GET', '/admin/realms/options'));
    }
}
