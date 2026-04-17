<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Config;

/**
 * Transport-agnostic configuration for acquiring OAuth2 client-credentials
 * tokens and applying them to outbound Guzzle requests.
 */
final readonly class OAuth2Config
{
    /**
     * @param array<string, mixed> $extraPayload
     * @param array<string, string> $headers
     * @param array<string, mixed> $clientOptions
     */
    public function __construct(
        public string $tokenUrl,
        public ?string $clientId = null,
        public ?string $clientSecret = null,
        public ?string $scope = null,
        public ?string $grantType = 'client_credentials',
        public array $extraPayload = [],
        public string $requestOption = 'form_params',
        public array $headers = [],
        public array $clientOptions = [],
        public int $refreshLeeway = 30,
        public ?string $cacheKey = null,
    ) {
    }
}
