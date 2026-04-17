<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2;

/**
 * Immutable access-token value object used by the token provider and Guzzle
 * middleware.
 */
final readonly class AccessToken
{
    public function __construct(
        private string $token,
        private ?int $expiresAt = null,
        private string $tokenType = 'Bearer',
    ) {
    }

    public function getToken(): string
    {
        return $this->token;
    }

    public function getExpiresAt(): ?int
    {
        return $this->expiresAt;
    }

    public function getTokenType(): string
    {
        return $this->tokenType;
    }

    public function isExpired(int $leeway = 30): bool
    {
        return $this->expiresAt !== null && $this->expiresAt <= time() + $leeway;
    }
}
