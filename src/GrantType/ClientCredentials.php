<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\GrantType;

use GuzzleHttp\ClientInterface;
use Scop\SimpleOAuth2\AccessToken;
use Scop\SimpleOAuth2\Cache\TokenCacheInterface;
use Scop\SimpleOAuth2\Config\OAuth2Config;
use Scop\SimpleOAuth2\Provider\AccessTokenProviderInterface;
use Scop\SimpleOAuth2\Provider\ClientCredentialsTokenProvider;
use Scop\SimpleOAuth2\Response\TokenResponseNormalizerInterface;

/**
 * Compatibility grant type that accepts a Guzzle client plus a flexible
 * configuration array while delegating token acquisition to the internal
 * provider implementation.
 */
final class ClientCredentials implements AccessTokenProviderInterface
{
    private readonly ClientCredentialsTokenProvider $provider;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        ClientInterface $client,
        array $config,
        ?TokenResponseNormalizerInterface $tokenResponseNormalizer = null,
        ?TokenCacheInterface $cache = null,
    ) {
        $this->provider = new ClientCredentialsTokenProvider(
            $client,
            new OAuth2Config(
                tokenUrl: (string) ($config['token_url'] ?? $config['tokenUrl'] ?? ''),
                clientId: self::nullableString($config['client_id'] ?? $config['clientId'] ?? null),
                clientSecret: self::nullableString($config['client_secret'] ?? $config['clientSecret'] ?? null),
                scope: self::nullableString($config['scope'] ?? null),
                grantType: (string) ($config['grant_type'] ?? $config['grantType'] ?? 'client_credentials'),
                extraPayload: is_array($config['extra_payload'] ?? null)
                    ? $config['extra_payload']
                    : (is_array($config['extraPayload'] ?? null) ? $config['extraPayload'] : self::extractExtraPayload($config)),
                requestOption: (string) ($config['request_option'] ?? $config['requestOption'] ?? 'form_params'),
                headers: is_array($config['headers'] ?? null) ? $config['headers'] : [],
                clientOptions: is_array($config['client_options'] ?? null)
                    ? $config['client_options']
                    : (is_array($config['clientOptions'] ?? null) ? $config['clientOptions'] : []),
                refreshLeeway: (int) ($config['refresh_leeway'] ?? $config['refreshLeeway'] ?? 30),
                cacheKey: self::nullableString($config['cache_key'] ?? $config['cacheKey'] ?? null),
            ),
            $cache,
            $tokenResponseNormalizer,
        );
    }

    public function getAccessToken(): AccessToken
    {
        return $this->provider->getAccessToken();
    }

    public function invalidate(): void
    {
        $this->provider->invalidate();
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private static function extractExtraPayload(array $config): array
    {
        $reservedKeys = [
            'token_url',
            'tokenUrl',
            'client_id',
            'clientId',
            'client_secret',
            'clientSecret',
            'scope',
            'grant_type',
            'grantType',
            'request_option',
            'requestOption',
            'headers',
            'client_options',
            'clientOptions',
            'refresh_leeway',
            'refreshLeeway',
            'cache_key',
            'cacheKey',
        ];

        return array_diff_key($config, array_flip($reservedKeys));
    }

    private static function nullableString(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }
}
