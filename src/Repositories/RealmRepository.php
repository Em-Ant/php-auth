<?php

declare(strict_types=1);

namespace AuthServer\Repositories;

use AuthServer\Exceptions\StorageFailed;
use AuthServer\Interfaces\RealmRepository as IRepo;
use AuthServer\Models\PasswordPolicy;
use AuthServer\Models\Realm;

class RealmRepository implements IRepo
{
    use PagedListing;

    private \PDO $db;

    public function __construct(\PDO $db)
    {
        $this->db = $db;
    }

    /**
     * Paged listing. `total` counts all rows matching the filter, independent
     * of limit/offset. `$q` is a bound LIKE pattern from
     * ValidatesAdminInput::searchTerm; only a submitted filter becomes a
     * WHERE clause, so values stay bound and are never concatenated.
     *
     * @return array{items: Realm[], total: int}
     */
    public function searchAll(int $limit, int $offset, ?string $q = null): array
    {
        $where = $q === null ? '' : "WHERE name LIKE :q ESCAPE '\\'";

        $statement = $this->db->prepare(
            "SELECT *, COUNT(*) OVER() AS result_total
             FROM realms
             $where
             ORDER BY name
             LIMIT :limit OFFSET :offset"
        );
        if ($q !== null) {
            $statement->bindValue(':q', $q, \PDO::PARAM_STR);
        }
        self::bindPageParams($statement, $limit, $offset);

        return $this->fetchPagedPage(
            $statement,
            fn(array $r) => self::buildFromData($r),
            'failed to list realms'
        );
    }

    /**
     * Every realm, ordered by name.
     *
     * @return Realm[]
     */
    public function findAll(): array
    {
        try {
            $statement = $this->db->prepare('SELECT * FROM realms ORDER BY name');
            $statement->execute();

            return array_map(fn(array $r) => self::buildFromData($r), $statement->fetchAll());
        } catch (\PDOException $e) {
            throw new StorageFailed('failed to list realms', 0, $e);
        }
    }

    public function create(Realm $realm): Realm
    {
        try {
            $id = $realm->getId();

            $statement = $this->db->prepare(
                "INSERT INTO realms (
                    id, name, keys_id, refresh_token_expires_in, access_token_expires_in,
                    pending_login_expires_in, authenticated_login_expires_in,
                    session_expires_in, idle_session_expires_in,
                    offline_refresh_token_expires_in, scope,
                    password_min_length, password_min_lower, password_min_upper,
                    password_min_digits, password_min_special
                ) VALUES (
                    :id, :name, :keys_id, :refresh_token_expires_in, :access_token_expires_in,
                    :pending_login_expires_in, :authenticated_login_expires_in,
                    :session_expires_in, :idle_session_expires_in,
                    :offline_refresh_token_expires_in, :scope,
                    :password_min_length, :password_min_lower, :password_min_upper,
                    :password_min_digits, :password_min_special
                )"
            );
            $statement->execute(self::realmParams($realm, $id));

            return $this->findById($id) ?? $realm;
        } catch (\PDOException $e) {
            throw new StorageFailed('failed to create realm', 0, $e);
        }
    }

    public function update(Realm $realm): bool
    {
        try {
            $statement = $this->db->prepare(
                "UPDATE realms SET
                    name = :name,
                    keys_id = :keys_id,
                    refresh_token_expires_in = :refresh_token_expires_in,
                    access_token_expires_in = :access_token_expires_in,
                    pending_login_expires_in = :pending_login_expires_in,
                    authenticated_login_expires_in = :authenticated_login_expires_in,
                    session_expires_in = :session_expires_in,
                    idle_session_expires_in = :idle_session_expires_in,
                    offline_refresh_token_expires_in = :offline_refresh_token_expires_in,
                    scope = :scope,
                    password_min_length = :password_min_length,
                    password_min_lower = :password_min_lower,
                    password_min_upper = :password_min_upper,
                    password_min_digits = :password_min_digits,
                    password_min_special = :password_min_special
                WHERE id = :id"
            );
            return $statement->execute(self::realmParams($realm, $realm->getId()));
        } catch (\PDOException $e) {
            throw new StorageFailed('failed to update realm', 0, $e);
        }
    }

    public function delete(string $id): bool
    {
        try {
            $statement = $this->db->prepare(
                "DELETE FROM realms WHERE id = :id"
            );
            $statement->execute([':id' => $id]);
            return $statement->rowCount() > 0;
        } catch (\PDOException $e) {
            throw new StorageFailed('failed to delete realm', 0, $e);
        }
    }

    public function findById(string $id): ?Realm
    {
        $r = $this->fetchOne(
            "SELECT * FROM realms WHERE id = :id",
            [':id' => $id],
            "failed to load realm by id $id"
        );

        return $r === null ? null : self::buildFromData($r);
    }

    public function findByName(string $name): ?Realm
    {
        $r = $this->fetchOne(
            "SELECT * FROM realms WHERE name = :name",
            [':name' => $name],
            "failed to load realm by name $name"
        );

        return $r === null ? null : self::buildFromData($r);
    }

    private function fetchOne(string $sql, array $params, string $errorMessage): ?array
    {
        try {
            $statement = $this->db->prepare($sql);
            $statement->execute($params);

            $r = $statement->fetch();

            return $r === false ? null : $r;
        } catch (\PDOException $e) {
            throw new StorageFailed($errorMessage, 0, $e);
        }
    }

    private static function realmParams(Realm $realm, string $id): array
    {
        $policy = $realm->getPasswordPolicy();

        return [
            ':id' => $id,
            ':name' => $realm->getName(),
            ':keys_id' => $realm->getKeysId(),
            ':refresh_token_expires_in' => $realm->getRefreshTokenExpiresIn(),
            ':access_token_expires_in' => $realm->getAccessTokenExpiresIn(),
            ':pending_login_expires_in' => $realm->getPendingLoginExpiresIn(),
            ':authenticated_login_expires_in' => $realm->getAuthenticatedLoginExpiresIn(),
            ':session_expires_in' => $realm->getSessionExpiresIn(),
            ':idle_session_expires_in' => $realm->getIdleSessionExpiresIn(),
            ':offline_refresh_token_expires_in' => $realm->getOfflineRefreshTokenExpiresIn(),
            ':scope' => implode(' ', $realm->getScope()),
            ':password_min_length' => $policy->minLength,
            ':password_min_lower' => $policy->minLower,
            ':password_min_upper' => $policy->minUpper,
            ':password_min_digits' => $policy->minDigits,
            ':password_min_special' => $policy->minSpecial,
        ];
    }

    private static function buildFromData(array $r): Realm
    {
        return new Realm(
            $r['id'],
            $r['name'],
            $r['keys_id'],
            (int) $r['refresh_token_expires_in'],
            (int) $r['access_token_expires_in'],
            (int) $r['pending_login_expires_in'],
            (int) $r['authenticated_login_expires_in'],
            (int) $r['session_expires_in'],
            (int) $r['idle_session_expires_in'],
            $r['scope'],
            $r['created_at'],
            (int) ($r['offline_refresh_token_expires_in'] ?? 2592000),
            PasswordPolicy::fromRow($r)
        );
    }
}
