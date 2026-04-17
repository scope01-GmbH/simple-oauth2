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
 * Pass-through normalizer for standards-compliant OAuth2 token responses.
 */
final class DefaultTokenResponseNormalizer implements TokenResponseNormalizerInterface
{
    public function normalize(array $payload): array
    {
        return $payload;
    }
}
