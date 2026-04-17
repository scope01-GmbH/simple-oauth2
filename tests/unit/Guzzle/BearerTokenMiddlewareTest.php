<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Tests\unit\Guzzle;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Scop\SimpleOAuth2\AccessToken;
use Scop\SimpleOAuth2\Guzzle\BearerTokenMiddleware;
use Scop\SimpleOAuth2\Provider\AccessTokenProviderInterface;

/**
 * Covers Authorization-header injection for the shared Guzzle Bearer-token
 * middleware.
 */
class BearerTokenMiddlewareTest extends TestCase
{
    /**
     * Ensures that the middleware adds the configured Bearer token when no
     * Authorization header is present yet.
     */
    public function testMiddlewareAddsAuthorizationHeader(): void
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
        $stack->push(BearerTokenMiddleware::create($provider));
        $stack->push(Middleware::history($history));

        $client = new Client(['handler' => $stack]);
        $client->request('GET', 'https://api.example/items');

        static::assertCount(1, $history);
        static::assertSame('Bearer token-1', $history[0]['request']->getHeaderLine('Authorization'));
    }

    /**
     * Confirms that an existing Authorization header is respected so callers
     * can override the middleware when required.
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
        $stack->push(BearerTokenMiddleware::create($provider));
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
}
