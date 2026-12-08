<?php

declare(strict_types=1);

namespace AuthServer\Services;

use function AuthServer\getGuid;

class SecretsService
{
    private array $config;

    public function __construct(?array $config = null)
    {
        $this->config = $config ?? [];
    }

    public function generateCode(): string
    {
        return join('.', [getGuid(), getGuid(), getGuid()]);
    }

    public function hashPassword(string $password): string
    {
        $algo = $this->config['algorithm'] ?? 'argon2id';

        if ($algo === 'argon2id') {
            return $this->hashArgon2id($password);
        }

        return password_hash($password, PASSWORD_BCRYPT, [
            'cost' => $this->config['bcrypt_cost'] ?? 12,
        ]);
    }

    /**
     * Argon2id with a single-thread fallback. Some builds — shared hosting in
     * particular — compile Argon2 without thread support, so any `threads`
     * value other than 1 makes password_hash() throw a ValueError. Retry once
     * with one thread instead of failing the request; the configured value is
     * still honoured wherever the build supports it.
     */
    private function hashArgon2id(string $password): string
    {
        $options = [
            'memory_cost' => $this->config['argon2_memory_cost'] ?? 1024,
            'time_cost' => $this->config['argon2_time_cost'] ?? 2,
            'threads' => $this->config['argon2_threads'] ?? 1,
        ];

        try {
            return password_hash($password, PASSWORD_ARGON2ID, $options);
        } catch (\ValueError) {
            return password_hash($password, PASSWORD_ARGON2ID, [...$options, 'threads' => 1]);
        }
    }

    public function validatePassword(string $plain, string $hash): bool
    {
        return password_verify($plain, $hash);
    }
}
