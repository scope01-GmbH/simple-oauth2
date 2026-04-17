<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Tests\unit;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Scop\SimpleOAuth2\AccessToken;
use Scop\SimpleOAuth2\OAuth2Middleware;
use Scop\SimpleOAuth2\Provider\AccessTokenProviderInterface;

/**
 * Covers the OAuth2 middleware adapter that can be pushed directly onto a
 * Guzzle handler stack.
 */
class OAuth2MiddlewareTest extends TestCase
{
    /**
     * Ensures that the middleware behaves like a classic stack middleware and
     * injects the access token into outgoing requests.
     */
    public function testMiddlewareInjectsAuthorizationHeader(): void
    {
        $history = [];
        $provider = new class implements AccessTokenProviderInterface {
            public function getAccessToken(): AccessToken
            {
                return new AccessToken('token-1', time() + 3600);
            }

            public function invalidate(): void
            {
            }
        };

        $stack = HandlerStack::create(new MockHandler([new Response(200)]));
        $stack->push(new OAuth2Middleware($provider));
        $stack->push(Middleware::history($history));

        $client = new Client(['handler' => $stack]);
        $client->request('GET', 'https://api.example/items');

        static::assertCount(1, $history);
        static::assertSame('Bearer token-1', $history[0]['request']->getHeaderLine('Authorization'));
    }

    /**
     * Confirms that callers can still provide their own Authorization header
     * without the middleware replacing it.
     */
    public function testMiddlewareDoesNotOverrideExistingAuthorizationHeader(): void
    {
        $history = [];
        $provider = new class implements AccessTokenProviderInterface {
            public function getAccessToken(): AccessToken
            {
                return new AccessToken('token-1', time() + 3600);
            }

            public function invalidate(): void
            {
            }
        };

        $stack = HandlerStack::create(new MockHandler([new Response(200)]));
        $stack->push(new OAuth2Middleware($provider));
        $stack->push(Middleware::history($history));

        $client = new Client(['handler' => $stack]);
        $client->request('GET', 'https://api.example/items', [
            'headers' => [
                'Authorization' => 'Bearer custom-token',
            ],
        ]);

        static::assertCount(1, $history);
        static::assertSame('Bearer custom-token', $history[0]['request']->getHeaderLine('Authorization'));
    }

    /**
     * Confirms that a single 401 response invalidates the cached token and
     * retries the request once with a freshly acquired token.
     */
    public function testMiddlewareRetriesOnceAfterUnauthorizedResponse(): void
    {
        $history = [];
        $provider = new class implements AccessTokenProviderInterface {
            private int $calls = 0;

            public function getAccessToken(): AccessToken
            {
                $this->calls++;

                return new AccessToken('token-' . $this->calls, time() + 3600);
            }

            public function invalidate(): void
            {
            }
        };

        $stack = HandlerStack::create(new MockHandler([
            new Response(401),
            new Response(200),
        ]));
        $stack->push(new OAuth2Middleware($provider));
        $stack->push(Middleware::history($history));

        $client = new Client(['handler' => $stack]);
        $response = $client->request('GET', 'https://api.example/items');

        static::assertSame(200, $response->getStatusCode());
        static::assertCount(2, $history);
        static::assertSame('Bearer token-1', $history[0]['request']->getHeaderLine('Authorization'));
        static::assertSame('Bearer token-2', $history[1]['request']->getHeaderLine('Authorization'));
    }
}
