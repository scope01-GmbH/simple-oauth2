<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Cache;

use Scop\SimpleOAuth2\AccessToken;

/**
 * Simple per-process token cache that is sufficient for most web-request
 * lifecycles and test scenarios.
 */
final class InMemoryTokenCache implements TokenCacheInterface
{
    /**
     * @var array<string, AccessToken>
     */
    private array $tokens = [];

    public function get(string $key): ?AccessToken
    {
        return $this->tokens[$key] ?? null;
    }

    public function set(string $key, AccessToken $token): void
    {
        $this->tokens[$key] = $token;
    }

    public function delete(string $key): void
    {
        unset($this->tokens[$key]);
    }
}
