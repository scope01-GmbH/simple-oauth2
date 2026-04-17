<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Response;

/**
 * Normalizes provider-specific token responses into a common structure with
 * keys such as access_token, token_type, expires_in or expires_at.
 */
interface TokenResponseNormalizerInterface
{
    /**
     * @param array<string, mixed> $payload
     *
     * @return array<string, mixed>
     */
    public function normalize(array $payload): array;
}
