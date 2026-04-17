<?php declare(strict_types=1);

/**
 * Implemented by scope01 GmbH team https://scope01.com
 *
 * @copyright scope01 GmbH https://scope01.com
 * @license MIT License
 * @link https://scope01.com
 */

namespace Scop\SimpleOAuth2\Exception;

/**
 * Raised when the token endpoint returns malformed data or cannot be
 * interpreted as a usable OAuth2 access token response.
 */
final class OAuth2Exception extends \RuntimeException
{
}
