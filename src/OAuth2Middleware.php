<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2;

use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Scop\SimpleOAuth2\Provider\AccessTokenProviderInterface;

/**
 * Guzzle middleware adapter that follows a classic callable middleware pattern
 * so existing integrations can migrate with minimal code changes.
 */
final class OAuth2Middleware
{
    public function __construct(
        private readonly AccessTokenProviderInterface $accessTokenProvider,
    ) {
    }

    public function __invoke(callable $handler): callable
    {
        return function (RequestInterface $request, array $options) use ($handler) {
            $authorizedRequest = $this->signRequest($request);
            $retryOptions = $options;
            $retryOptions['scop_simple_oauth2_retry'] = $retryOptions['scop_simple_oauth2_retry'] ?? false;

            return $handler($authorizedRequest, $retryOptions)->then(
                function (ResponseInterface $response) use ($request, $handler, $retryOptions) {
                    if ($response->getStatusCode() !== 401 || $retryOptions['scop_simple_oauth2_retry'] === true) {
                        return $response;
                    }

                    $this->accessTokenProvider->invalidate();
                    $retryRequest = $this->signRequest($request);
                    $retryOptions['scop_simple_oauth2_retry'] = true;

                    return $handler($retryRequest, $retryOptions);
                }
            );
        };
    }

    private function signRequest(RequestInterface $request): RequestInterface
    {
        if ($request->hasHeader('Authorization')) {
            return $request;
        }

        $token = $this->accessTokenProvider->getAccessToken();

        return $request->withHeader(
            'Authorization',
            sprintf('%s %s', $token->getTokenType(), $token->getToken())
        );
    }
}
