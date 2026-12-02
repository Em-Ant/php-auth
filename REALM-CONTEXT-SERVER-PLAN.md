# Realm context — server support plan

**Repos:** backend `php_auth_server` (the work to do), frontend `php-auth-admin-ui`
(this repo: docs + mocks updated now, API wiring later).

**Status:** agreed. Two additive server changes ship; one feature option is dropped.

## Decisions

| # | Item | Decision |
|---|---|---|
| 1 | `q` prefix search on `GET /admin/realms` | **Do** — mirrors users/clients |
| 3 | Audit "Global" view (`realm_id IS NULL`) | **Drop** — no separate view; the realm view is strictly scoped |
| 6 | `GET /admin/realms/options` | **Do** — full `{id, name}` catalog, no pagination |

### Why #3 is dropped

`audit_logs.realm_id` is nullable by design (migration 009: "NULL for cross-realm
ops"), but the current admin API **never writes a NULL**: every audited write is
owned by one realm, resolved by the controller before the service logs it
(`AuditLogWriter::log` always receives a realm; the four delete paths pass
`$existing?->getRealmId()` and the controllers 404 on a missing target first).
`actor_id` is the column that is null for static-API-key writes, **not**
`realm_id`. A realm-scoped audit call already sends `realm_id=<active>`, and
`(:realm_id IS NULL OR realm_id = :realm_id)` excludes any NULL rows. So there is
nothing to isolate and nothing to build: no Global view, no new query mode.

If a future cross-realm/global writer is added, that writer ships with the read
side it needs; we do not build a speculative `realm_id IS NULL` filter now.

---

## API contracts

Both endpoints require the standard `Authorization: Bearer <admin JWT>`
(§1 of API-CONTRACT). Response headers are unchanged
(`Content-Type: application/json`, `Cache-Control: no-store`, `Pragma: no-cache`).

### `GET /admin/realms` — add `q`

| Param | Required | Notes |
|---|---|---|
| `limit` | no | unchanged: default 50, valid 1–200, out-of-range silently → 50 |
| `offset` | no | unchanged: default 0 |
| `q` | no | **new.** Prefix type-ahead on `name` |

`q` semantics (identical to `/admin/users` and `/admin/clients`):

- Matches the **start** of `name`; a mid-string fragment matches nothing.
- Trimmed; blank/whitespace is treated as absent (full list, no filter).
- ASCII case-insensitive (SQLite `LIKE`); no Unicode case folding.
- `%`, `_` and `\` match literally (the term is escaped and bound, never concatenated).
- Terms over 128 chars are truncated.
- Combines with pagination (AND). `total` is the count of the filtered set.
- An invalid/odd `q` is never a `400`; it just narrows or empties the result.

Request:

```
GET /admin/realms?q=adm&limit=50&offset=0
```

Response `200` (unchanged list envelope):

```json
{
  "items": [
    {
      "id": "22222222-2222-2222-2222-222222222222",
      "name": "admin",
      "keys_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
      "refresh_token_expires_in": 1800,
      "access_token_expires_in": 300,
      "pending_login_expires_in": 300,
      "authenticated_login_expires_in": 300,
      "session_expires_in": 86400,
      "idle_session_expires_in": 1800,
      "offline_refresh_token_expires_in": 2592000,
      "password_policy": {
        "min_length": 8, "min_lower": 0, "min_upper": 0, "min_digits": 1, "min_special": 1
      },
      "scope": "openid profile email",
      "created_at": "2026-01-10 09:00:00"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

Edge cases:

| Request | Result |
|---|---|
| `q=` or `q=%20%20` | no filter — same as omitting `q` |
| `q=dmi` | `total: 0` (substring, not prefix) |
| `q=adm` | only `admin` |
| `q=%25` | only names starting with a literal `%` |
| `q=` (200 chars) | truncated to 128, still paginates |
| `q=adm&limit=1` | filtered `total` drives the pager; `LIMIT/OFFSET` page the filtered set |

### `GET /admin/realms/options` — full realm catalog

A read-only, unpaginated list of **every** realm as `{ id, name }`, ordered by
`name` ascending (same order as the list). It exists so the realm switcher,
default-realm resolution and any remaining realm picker do not depend on the
200-row `limit` cap.

| Param | Notes |
|---|---|
| — | none. `limit`/`offset`/`q` are ignored if sent; no filters, no paging |

Request:

```
GET /admin/realms/options
```

Response `200`:

```json
{
  "items": [
    { "id": "22222222-2222-2222-2222-222222222222", "name": "admin" },
    { "id": "11111111-1111-1111-1111-111111111111", "name": "test" }
  ],
  "total": 2
}
```

Notes:

- Its shape is deliberately **not** the paginated list envelope (no `limit`/`offset`).
- `name` is unique (`name_ind`), so `{id, name}` is unambiguous.
- Only `id` and `name` are returned — no keys, TTLs or scope.
- Possible failures: `401` (auth) and `500` (`server_error`). No `404`; it is a collection.
- **Route ordering matters:** `options` is a static segment and must be registered
  **before** `GET /realms/{id}`, or `{id}` would swallow it. (FastRoute prefers static
  routes, but register first regardless.)

---

## Backend implementation (`php_auth_server`)

No migration, no DI change, no authorization change. Three files plus the route table.

### 1. `src/Controllers/Admin/RealmsController.php`

`list()` reads the query and passes the escaped prefix (helper already in the
`ValidatesAdminInput` trait, `searchTerm()`):

```php
public function list(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
{
    $query = $request->getQueryParams();
    $pagination = $this->paginationFromQuery($query);

    $result = $this->realms->searchAll(
        $pagination['limit'],
        $pagination['offset'],
        $this->searchTerm($query, 'q')
    );

    return JsonResponse::paginated(
        $response,
        array_map(fn(Realm $realm) => self::toArray($realm), $result['items']),
        $result['total'],
        $pagination['limit'],
        $pagination['offset']
    );
}
```

New `options()` action:

```php
public function options(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
{
    $items = array_map(
        static fn(Realm $realm): array => ['id' => $realm->getId(), 'name' => $realm->getName()],
        $this->realms->findAll()
    );

    return JsonResponse::create($response, ['items' => $items, 'total' => count($items)]);
}
```

### 2. `src/Interfaces/RealmRepository.php`

```php
/**
 * Paged listing; `total` covers all rows matching the filter.
 *
 * @return array{items: Realm[], total: int}
 */
public function searchAll(int $limit, int $offset, ?string $q = null): array;

/**
 * Every realm, ordered by name. Unpaginated.
 *
 * @return Realm[]
 */
public function findAll(): array;
```

The optional `$q` keeps the only existing caller (the controller) valid.

### 3. `src/Repositories/RealmRepository.php`

Add the bound `WHERE` when `$q` is submitted; keep `ORDER BY name`, paging and
`COUNT(*) OVER()`:

```php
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

public function findAll(): array
{
    try {
        $statement = $this->db->query('SELECT * FROM realms ORDER BY name');
        return array_map(fn(array $r) => self::buildFromData($r), $statement->fetchAll());
    } catch (\PDOException $e) {
        throw new StorageFailed('failed to list realms', 0, $e);
    }
}
```

Notes:

- Only `name` is searched; `keys_id` and TTL/policy columns are not.
- `PagedListing::fetchPagedPage` maps an empty result to `total: 0`.
- The unique `realms(name)` index (`name_ind`, migration 000) serves `findAll`'s
  order; a case-insensitive `LIKE` may not use it, which is fine while realms stay few.
- The `ESCAPE '\'` clause pairs with `searchTerm()`; no concatenation of user input.

### 4. `src/App/AppBuilder.php`

Register the static route before the `{id}` route:

```php
$group->get('/realms', [$realmsController, 'list']);
$group->get('/realms/options', [$realmsController, 'options']); // static — before {id}
$group->post('/realms', [$realmsController, 'create']);
$group->get(self::REALMS_ID_ROUTE, [$realmsController, 'read']);
$group->put(self::REALMS_ID_ROUTE, [$realmsController, 'update']);
$group->delete(self::REALMS_ID_ROUTE, [$realmsController, 'delete']);
```

### 5. Server tests

`tests/Integration/AdminSearchTest.php` (mirror the users/clients cases), using
the seeded realms `web`, `test`, `admin`:

- prefix narrows to one realm (`q=adm` → `admin`);
- substring does not match (`q=dmi` → `total: 0`);
- `%`/`_`/`\` match literally; a bare `%` is not match-all;
- empty/whitespace `q` behaves like no filter;
- over-long `q` truncates to 128 and leaves `limit` at its default;
- `q` composes with pagination (filtered `total` independent of `limit`/`offset`).

New `tests/Integration/AdminRealmsOptionsTest.php`:

- `GET /admin/realms/options` returns every realm as exactly `{id, name}`, sorted by name;
- `total` equals the number of realms;
- pagination params are ignored;
- unauthenticated → `401`.

Optionally extend `tests/Integration/Repositories/RealmRepositoryTest.php` with a
repository-level `searchAll(..., q)` and `findAll()` case.

### 6. Server verification

```bash
composer test      # unit + integration
composer check     # phpstan level 5 + phpcs PSR12
```

Keep the changed PHP Sonar "Sonar way" clean: bind `q` (never concatenate), no
nested ternaries, early returns, typed signatures.

---

## Docs to update

**Both repos carry a copy of the contract; keep them identical.**

- `php_auth_server/.scratch/admin-ui/API-CONTRACT.md`
- `php-auth-admin-ui/.scratch/admin-ui/API-CONTRACT.md` *(updated now)*
  - §Filters table: `/admin/realms` → `q`.
  - §Search note: add "on `/admin/realms` the start of `name`".
  - §Endpoint summary: add `GET /realms/options` to the Realms row.
  - §5.1: `GET /admin/realms` now has the `q` filter; add the
    `GET /admin/realms/options` contract.
- `php_auth_server/README.md` — add realms to the search note.
- `php-auth-admin-ui/docs/adr/0005-active-realm-context.md` *(updated now)* — record
  the audit decision (no Global view) and the two server read paths.

---

## Frontend (this repo)

Updated **now**, so the app can be built against a backend that already offers
the two endpoints:

- `src/shared/api/contract.ts` — `RealmOption`, `RealmOptions` types.
- `src/mocks/handlers.ts` — realm list honours `q`; new `GET */admin/realms/options`
  handler (registered before `:id`).
- `src/mocks/handlers.test.ts` — prefix filter, no substring, options shape.

Deferred to the realm-context issues (not this task):

- `src/entities/realms/api.ts` — `RealmsListParams.q` sent as `?q=`; new
  `listRealmOptions()` calling `/admin/realms/options`.
- `src/pages/realms/params.ts` — read `q` from the URL.
- `src/pages/realms/Realms.tsx` — search input round-tripping through the URL.
- `src/app/model/realm` / `src/app/routes.tsx` — default-admin resolution and the
  `:realmId` guard read the options catalog instead of `CATALOG_LIMIT`.

---

## Acceptance criteria

- `GET /admin/realms?q=<prefix>` filters by name prefix, escapes `%`/`_`/`\`, and
  pages correctly; empty `q` is unfiltered.
- `GET /admin/realms/options` returns all realms as `{id, name}` sorted by name,
  with no paging and no cap.
- Neither change alters an existing response shape, status, or auth rule.
- Both API-CONTRACT copies, the server README, and ADR-0005 match the implemented wire format.
- The mock handlers and their tests match the same contract.

## Out of scope

- Per-realm authorization (realm-context issue 07) — decision only.
- `q` on `/admin/roles` (entity-search issue 03) — separate feature.
- Any audit `realm_id IS NULL` query mode (dropped here).
- Realm switcher pagination (options covers the switcher; `q` covers search).
