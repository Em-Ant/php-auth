<?php

declare(strict_types=1);

namespace AuthServer\Tests\Integration\Repositories;

use AuthServer\Exceptions\StorageFailed;
use AuthServer\Repositories\RealmRepository;
use AuthServer\Tests\Integration\RepositoryTestCase;
use AuthServer\Tests\Support\FailingPdo;

class RealmRepositoryTest extends RepositoryTestCase
{
    private RealmRepository $repo;

    protected function setUp(): void
    {
        $this->repo = new RealmRepository(self::$pdo);
    }

    public function testFindByIdReturnsRealm(): void
    {
        $realm = $this->repo->findById('84be68b8-7936-4422-bb4d-b741d2292a9f');
        self::assertNotNull($realm);
        self::assertSame('web', $realm->getName());
    }

    public function testFindByIdReturnsNullForMissing(): void
    {
        self::assertNull($this->repo->findById('nonexistent'));
    }

    public function testFindByNameReturnsRealm(): void
    {
        $realm = $this->repo->findByName('test');
        self::assertNotNull($realm);
        self::assertSame('c03aa58c-2888-4f40-821c-4aadf5c58f6f', $realm->getId());
    }

    public function testFindByNameReturnsNullForMissing(): void
    {
        self::assertNull($this->repo->findByName('ghost'));
    }

    public function testStorageFailureThrows(): void
    {
        $repo = new RealmRepository(new FailingPdo());

        $this->expectException(StorageFailed::class);
        $repo->findByName('web');
    }

    public function testSearchAllFiltersByNamePrefix(): void
    {
        $page = $this->repo->searchAll(50, 0, 'adm%');

        self::assertSame(1, $page['total']);
        self::assertSame('admin', $page['items'][0]->getName());
    }

    public function testSearchAllWithoutFilterListsEveryRealm(): void
    {
        $page = $this->repo->searchAll(50, 0);

        self::assertGreaterThanOrEqual(3, $page['total']);
        self::assertCount($page['total'], $page['items']);
    }

    public function testFindAllReturnsEveryRealmSortedByName(): void
    {
        $names = array_map(static fn($realm) => $realm->getName(), $this->repo->findAll());

        $sorted = $names;
        sort($sorted);
        self::assertSame($sorted, $names);
        self::assertContains('web', $names);
        self::assertContains('admin', $names);
    }

    public function testFindAllStorageFailureThrows(): void
    {
        $repo = new RealmRepository(new FailingPdo());

        $this->expectException(StorageFailed::class);
        $repo->findAll();
    }
}
