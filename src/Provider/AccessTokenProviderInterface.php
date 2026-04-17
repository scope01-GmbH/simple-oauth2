<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Provider;

use Scop\SimpleOAuth2\AccessToken;

/**
 * Provides access tokens for authenticated HTTP clients and allows cached
 * tokens to be invalidated explicitly when required.
 */
interface AccessTokenProviderInterface
{
    public function getAccessToken(): AccessToken;

    public function invalidate(): void;
}
