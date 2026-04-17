# Scop Simple OAuth2

Small OAuth2 client-credentials middleware for Guzzle.

The package is intentionally narrow in scope:
- OAuth2 `client_credentials`
- Bearer token injection for Guzzle
- lightweight compatibility API for existing middleware-based integrations
- optional token-response normalization for provider-specific payloads

It is not intended to be a full OAuth2 framework.

## Installation

```bash
composer require scop/simple-oauth2
```

## Basic usage

```php
use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use Scop\SimpleOAuth2\GrantType\ClientCredentials;
use Scop\SimpleOAuth2\OAuth2Middleware;

$grantType = new ClientCredentials(
    new Client(),
    [
        'token_url' => 'https://oauth.example/token',
        'client_id' => 'client-id',
        'client_secret' => 'client-secret',
    ]
);

$stack = HandlerStack::create();
$stack->push(new OAuth2Middleware($grantType));

$client = new Client([
    'handler' => $stack,
]);

$response = $client->request('GET', 'https://api.example/protected-resource');
```

## Provider-specific payloads

If the token endpoint expects non-standard payload fields, pass them through the
config array. Unknown config keys are treated as extra payload values.

```php
$grantType = new ClientCredentials(
    new Client(),
    [
        'token_url' => 'https://provider.example/token',
        'accountId' => 'account-123',
        'apiKey' => 'secret-xyz',
        'request_option' => 'json',
        'headers' => [
            'accept' => 'application/json',
            'content-type' => 'application/*+json',
        ],
    ]
);
```

## Custom token response normalization

Some providers do not return standard OAuth2 fields such as `access_token` and
`expires_in`. In that case you can pass a custom normalizer.

```php
use Scop\SimpleOAuth2\GrantType\ClientCredentials;
use Scop\SimpleOAuth2\Response\TokenResponseNormalizerInterface;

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
    new Client(),
    ['token_url' => 'https://provider.example/token'],
    $normalizer
);
```

## Public API

The package is primarily intended to be used through:
- `Scop\SimpleOAuth2\GrantType\ClientCredentials`
- `Scop\SimpleOAuth2\OAuth2Middleware`
- `Scop\SimpleOAuth2\Response\TokenResponseNormalizerInterface`

Lower-level classes are available for advanced use cases but may be less stable
than the main compatibility path above.

## Testing

```bash
vendor/bin/phpunit -c phpunit.xml.dist
```

## License

MIT
