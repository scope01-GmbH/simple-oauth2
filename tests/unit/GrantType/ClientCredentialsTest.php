<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Tests\unit\GrantType;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Scop\SimpleOAuth2\GrantType\ClientCredentials;
use Scop\SimpleOAuth2\Response\TokenResponseNormalizerInterface;

/**
 * Verifies the client-credentials compatibility adapter that accepts a Guzzle
 * client plus a flexible configuration array.
 */
class ClientCredentialsTest extends TestCase
{
    /**
     * Ensures that compatibility config values are mapped into the internal
     * provider correctly, including extra payload fields for custom OAuth
     * endpoints.
     */
    public function testGrantTypeUsesFlexibleConfigurationArray(): void
    {
        $history = [];
        $mockHandler = new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'access_token' => 'compat-token',
                'expires_in' => 3600,
            ], JSON_THROW_ON_ERROR)),
        ]);

        $stack = HandlerStack::create($mockHandler);
        $stack->push(Middleware::history($history));

        $grantType = new ClientCredentials(
            new Client(['handler' => $stack]),
            [
                'token_url' => 'https://oauth.example/token',
                'tenantUid' => 'tenant-1',
                'apiKey' => 'secret-1',
                'request_option' => 'json',
                'headers' => [
                    'accept' => 'application/json',
                ],
            ]
        );

        $token = $grantType->getAccessToken();

        static::assertSame('compat-token', $token->getToken());
        static::assertCount(1, $history);
        static::assertSame('application/json', $history[0]['request']->getHeaderLine('accept'));
        static::assertStringContainsString('"tenantUid":"tenant-1"', (string) $history[0]['request']->getBody());
        static::assertStringContainsString('"apiKey":"secret-1"', (string) $history[0]['request']->getBody());
    }

    /**
     * Confirms that the compatibility grant type still supports custom token
     * response normalizers for provider-specific payloads such as Traceparts.
     */
    public function testGrantTypeSupportsCustomResponseNormalizer(): void
    {
        $mockHandler = new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'token' => 'mapped-token',
                'expiryDate' => '2099-01-01T00:00:00+00:00',
            ], JSON_THROW_ON_ERROR)),
        ]);

        $normalizer = new class implements TokenResponseNormalizerInterface {
            public function normalize(array $payload): array
            {
                return [
                    'access_token' => $payload['token'] ?? null,
                    'expires_at' => $payload['expiryDate'] ?? null,
                ];
            }
        };

        $grantType = new ClientCredentials(
            new Client(['handler' => HandlerStack::create($mockHandler)]),
            [
                'token_url' => 'https://oauth.example/token',
            ],
            $normalizer
        );

        $token = $grantType->getAccessToken();

        static::assertSame('mapped-token', $token->getToken());
        static::assertSame(strtotime('2099-01-01T00:00:00+00:00'), $token->getExpiresAt());
    }
}
