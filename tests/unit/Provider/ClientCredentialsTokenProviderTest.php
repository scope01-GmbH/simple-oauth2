<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Tests\unit\Provider;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Scop\SimpleOAuth2\AccessToken;
use Scop\SimpleOAuth2\Cache\InMemoryTokenCache;
use Scop\SimpleOAuth2\Config\OAuth2Config;
use Scop\SimpleOAuth2\Exception\OAuth2Exception;
use Scop\SimpleOAuth2\Provider\ClientCredentialsTokenProvider;
use Scop\SimpleOAuth2\Response\TokenResponseNormalizerInterface;

/**
 * Verifies token acquisition, caching and provider-specific response
 * normalization for the shared OAuth2 client-credentials provider.
 */
class ClientCredentialsTokenProviderTest extends TestCase
{
    /**
     * Ensures that standard client-credentials payloads are posted once and
     * then reused from the cache until they approach expiry.
     */
    public function testGetAccessTokenCachesValidTokenResponses(): void
    {
        $history = [];
        $mockHandler = new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'access_token' => 'token-1',
                'expires_in' => 3600,
                'token_type' => 'Bearer',
            ], JSON_THROW_ON_ERROR)),
        ]);

        $stack = HandlerStack::create($mockHandler);
        $stack->push(Middleware::history($history));

        $client = new Client([
            'handler' => $stack,
        ]);
        $cache = new InMemoryTokenCache();
        $provider = new ClientCredentialsTokenProvider(
            $client,
            new OAuth2Config(
                tokenUrl: 'https://oauth.example/token',
                clientId: 'client-id',
                clientSecret: 'client-secret',
                scope: 'catalog.read'
            ),
            $cache
        );

        $firstToken = $provider->getAccessToken();
        $secondToken = $provider->getAccessToken();

        static::assertSame('token-1', $firstToken->getToken());
        static::assertSame('token-1', $secondToken->getToken());
        static::assertCount(1, $history);

        $requestBody = (string) $history[0]['request']->getBody();
        static::assertStringContainsString('grant_type=client_credentials', $requestBody);
        static::assertStringContainsString('client_id=client-id', $requestBody);
        static::assertStringContainsString('client_secret=client-secret', $requestBody);
        static::assertStringContainsString('scope=catalog.read', $requestBody);
    }

    /**
     * Confirms that provider-specific payload shapes can be normalized into the
     * shared access-token structure without coupling the library to one API.
     */
    public function testGetAccessTokenSupportsCustomResponseNormalization(): void
    {
        $mockHandler = new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'token' => 'traceparts-token',
                'expiryDate' => '2099-01-01T00:00:00+00:00',
            ], JSON_THROW_ON_ERROR)),
        ]);

        $client = new Client(['handler' => HandlerStack::create($mockHandler)]);
        $normalizer = new class implements TokenResponseNormalizerInterface {
            public function normalize(array $payload): array
            {
                return [
                    'access_token' => $payload['token'] ?? null,
                    'expires_at' => $payload['expiryDate'] ?? null,
                ];
            }
        };

        $provider = new ClientCredentialsTokenProvider(
            $client,
            new OAuth2Config(
                tokenUrl: 'https://oauth.example/token',
                extraPayload: ['tenantUid' => 'tenant', 'apiKey' => 'api-key'],
                requestOption: 'json',
                headers: [
                    'accept' => 'application/json',
                    'content-type' => 'application/*+json',
                ]
            ),
            null,
            $normalizer
        );

        $token = $provider->getAccessToken();

        static::assertSame('traceparts-token', $token->getToken());
        static::assertSame(strtotime('2099-01-01T00:00:00+00:00'), $token->getExpiresAt());
    }

    /**
     * Verifies that invalidating the provider cache forces the next token
     * request to hit the token endpoint again.
     */
    public function testInvalidateClearsCachedToken(): void
    {
        $mockHandler = new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'access_token' => 'token-1',
                'expires_in' => 3600,
            ], JSON_THROW_ON_ERROR)),
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'access_token' => 'token-2',
                'expires_in' => 3600,
            ], JSON_THROW_ON_ERROR)),
        ]);

        $client = new Client(['handler' => HandlerStack::create($mockHandler)]);
        $provider = new ClientCredentialsTokenProvider(
            $client,
            new OAuth2Config(tokenUrl: 'https://oauth.example/token')
        );

        static::assertSame('token-1', $provider->getAccessToken()->getToken());

        $provider->invalidate();

        static::assertSame('token-2', $provider->getAccessToken()->getToken());
    }

    /**
     * Ensures that expired cached tokens are not reused and trigger a fresh
     * token request immediately.
     */
    public function testGetAccessTokenRefreshesExpiredCachedToken(): void
    {
        $history = [];
        $mockHandler = new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'access_token' => 'fresh-token',
                'expires_in' => 3600,
            ], JSON_THROW_ON_ERROR)),
        ]);

        $stack = HandlerStack::create($mockHandler);
        $stack->push(Middleware::history($history));
        $cache = new InMemoryTokenCache();
        $cache->set('test-cache-key', new AccessToken('expired-token', time() - 60));

        $provider = new ClientCredentialsTokenProvider(
            new Client(['handler' => $stack]),
            new OAuth2Config(
                tokenUrl: 'https://oauth.example/token',
                cacheKey: 'test-cache-key',
            ),
            $cache
        );

        $token = $provider->getAccessToken();

        static::assertSame('fresh-token', $token->getToken());
        static::assertCount(1, $history);
    }

    /**
     * Verifies that malformed token endpoint responses fail loudly instead of
     * producing an unusable access-token object.
     */
    public function testGetAccessTokenThrowsForMissingAccessToken(): void
    {
        $provider = new ClientCredentialsTokenProvider(
            new Client([
                'handler' => HandlerStack::create(new MockHandler([
                    new Response(200, ['Content-Type' => 'application/json'], json_encode([
                        'expires_in' => 3600,
                    ], JSON_THROW_ON_ERROR)),
                ])),
            ]),
            new OAuth2Config(tokenUrl: 'https://oauth.example/token')
        );

        $this->expectException(OAuth2Exception::class);
        $this->expectExceptionMessage('access_token');

        $provider->getAccessToken();
    }
}
