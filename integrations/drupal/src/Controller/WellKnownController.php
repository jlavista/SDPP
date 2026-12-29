<?php

declare(strict_types=1);

namespace Drupal\sdpp\Controller;

use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Cache\CacheableResponse;
use Drupal\Core\Controller\ControllerBase;
use Drupal\sdpp\Service\SdppValidator;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Serves /.well-known/sdpp/{stem}.json with CORS.
 */
final class WellKnownController extends ControllerBase {
  public function __construct(private readonly SdppValidator $validator) {}

  public static function create(ContainerInterface $container): self {
    return new self($container->get('sdpp.validator'));
  }

  public function serve(string $stem, Request $request): Response {
    $headers = [
      'Content-Type' => 'application/json',
      'Access-Control-Allow-Origin' => '*',
      'Access-Control-Allow-Methods' => 'GET, HEAD, OPTIONS',
      'Access-Control-Max-Age' => '86400',
      'X-Content-Type-Options' => 'nosniff',
    ];

    if ($request->getMethod() === 'OPTIONS') {
      return new Response('', 204, $headers);
    }

    $config = $this->config('sdpp.settings');
    $selectors = $config->get('selectors');
    $host = $request->getHost();
    $body = is_array($selectors) && $host === $config->get('domain')
      ? \SdppPublication::body($selectors, $host, $stem) : NULL;
    if ($body === NULL) {
      return new Response("Not Found\n", 404, ['Content-Type' => 'text/plain', 'Cache-Control' => 'no-store'] + $headers);
    }

    // Cache the full representation. Symfony suppresses the body when sending HEAD.
    $response = new CacheableResponse($body, 200, $headers + ['Cache-Control' => 'public, max-age=300']);
    $cacheable = (new CacheableMetadata())->addCacheableDependency($config)->addCacheContexts(['url.site', 'url.path']);
    $response->addCacheableDependency($cacheable);
    return $response;
  }
}
