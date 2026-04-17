<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Guzzle;

use Psr\Http\Message\RequestInterface;
use Scop\SimpleOAuth2\Provider\AccessTokenProviderInterface;

/**
 * Guzzle middleware that adds a Bearer token to outbound requests by
 * delegating token acquisition to an access-token provider.
 */
final class BearerTokenMiddleware
{
    public static function create(AccessTokenProviderInterface $accessTokenProvider): callable
    {
        return static function (callable $handler) use ($accessTokenProvider): callable {
            return static function (RequestInterface $request, array $options) use ($handler, $accessTokenProvider) {
                if (!$request->hasHeader('Authorization')) {
                    $token = $accessTokenProvider->getAccessToken();
                    $request = $request->withHeader(
                        'Authorization',
                        sprintf('%s %s', $token->getTokenType(), $token->getToken())
                    );
                }

                return $handler($request, $options);
            };
        };
    }
}
