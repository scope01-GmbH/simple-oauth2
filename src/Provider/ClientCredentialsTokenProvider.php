<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Provider;

use GuzzleHttp\ClientInterface;
use Scop\SimpleOAuth2\AccessToken;
use Scop\SimpleOAuth2\Cache\InMemoryTokenCache;
use Scop\SimpleOAuth2\Cache\TokenCacheInterface;
use Scop\SimpleOAuth2\Config\OAuth2Config;
use Scop\SimpleOAuth2\Exception\OAuth2Exception;
use Scop\SimpleOAuth2\Response\DefaultTokenResponseNormalizer;
use Scop\SimpleOAuth2\Response\TokenResponseNormalizerInterface;

/**
 * Resolves OAuth2 client-credentials access tokens and caches them until they
 * are close to expiry.
 */
final class ClientCredentialsTokenProvider implements AccessTokenProviderInterface
{
    private readonly TokenCacheInterface $cache;

    private readonly TokenResponseNormalizerInterface $tokenResponseNormalizer;

    public function __construct(
        private readonly ClientInterface $httpClient,
        private readonly OAuth2Config $config,
        ?TokenCacheInterface $cache = null,
        ?TokenResponseNormalizerInterface $tokenResponseNormalizer = null,
    ) {
        $this->cache = $cache ?? new InMemoryTokenCache();
        $this->tokenResponseNormalizer = $tokenResponseNormalizer ?? new DefaultTokenResponseNormalizer();
    }

    /**
     * @throws \JsonException
     */
    public function getAccessToken(): AccessToken
    {
        $cacheKey = $this->getCacheKey();
        $cachedToken = $this->cache->get($cacheKey);
        if ($cachedToken !== null && !$cachedToken->isExpired($this->config->refreshLeeway)) {
            return $cachedToken;
        }

        $token = $this->requestAccessToken();
        $this->cache->set($cacheKey, $token);

        return $token;
    }

    public function invalidate(): void
    {
        $this->cache->delete($this->getCacheKey());
    }

    private function requestAccessToken(): AccessToken
    {
        $payload = array_filter([
            'grant_type' => $this->config->grantType,
            'client_id' => $this->config->clientId,
            'client_secret' => $this->config->clientSecret,
            'scope' => $this->config->scope,
        ], static fn (mixed $value): bool => $value !== null && $value !== '');

        $payload = array_merge($payload, $this->config->extraPayload);

        $options = $this->config->clientOptions;
        $options['headers'] = array_merge($options['headers'] ?? [], $this->config->headers);
        $options[$this->config->requestOption] = $payload;

        $response = $this->httpClient->request('POST', $this->config->tokenUrl, $options);

        /** @var mixed $decoded */
        $decoded = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new OAuth2Exception('Token endpoint did not return a JSON object.');
        }

        $normalized = $this->tokenResponseNormalizer->normalize($decoded);
        $accessToken = $normalized['access_token'] ?? null;
        if (!is_string($accessToken) || $accessToken === '') {
            throw new OAuth2Exception('Token endpoint response does not contain a valid access_token.');
        }

        $tokenType = $normalized['token_type'] ?? 'Bearer';
        if (!is_string($tokenType) || $tokenType === '') {
            $tokenType = 'Bearer';
        }

        return new AccessToken(
            $accessToken,
            $this->resolveExpiresAt($normalized),
            $tokenType
        );
    }

    /**
     * @param array<string, mixed> $normalizedPayload
     */
    private function resolveExpiresAt(array $normalizedPayload): ?int
    {
        if (array_key_exists('expires_at', $normalizedPayload)) {
            return $this->normalizeTimeValue($normalizedPayload['expires_at'], true);
        }

        if (array_key_exists('expires_in', $normalizedPayload)) {
            return $this->normalizeTimeValue($normalizedPayload['expires_in'], false);
        }

        return null;
    }

    private function normalizeTimeValue(mixed $value, bool $absolute): ?int
    {
        if (is_int($value) || (is_string($value) && ctype_digit($value))) {
            $timestamp = (int) $value;

            return $absolute ? $timestamp : time() + $timestamp;
        }

        if (is_string($value) && $value !== '') {
            $timestamp = strtotime($value);
            if ($timestamp !== false) {
                return $timestamp;
            }
        }

        return null;
    }

    private function getCacheKey(): string
    {
        if ($this->config->cacheKey !== null && $this->config->cacheKey !== '') {
            return $this->config->cacheKey;
        }

        return sha1(json_encode([
            $this->config->tokenUrl,
            $this->config->clientId,
            $this->config->clientSecret,
            $this->config->scope,
            $this->config->grantType,
            $this->config->extraPayload,
            $this->config->requestOption,
            $this->config->headers,
        ], JSON_THROW_ON_ERROR));
    }
}
