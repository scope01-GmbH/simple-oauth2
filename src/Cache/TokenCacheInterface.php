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
 * Stores access tokens independently from the HTTP client so integrations can
 * choose their preferred cache strategy.
 */
interface TokenCacheInterface
{
    public function get(string $key): ?AccessToken;

    public function set(string $key, AccessToken $token): void;

    public function delete(string $key): void;
}
