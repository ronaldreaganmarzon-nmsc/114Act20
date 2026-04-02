<?php

declare(strict_types=1);

namespace App\Middleware;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\ExpiredException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Slim\Psr7\Response;

class AuthMiddleware implements MiddlewareInterface
{
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $authHeader = $request->getHeaderLine('Authorization');
        $token = null;

        if ($authHeader) {
            $parts = explode(' ', $authHeader);
            if (count($parts) === 2 && strtolower($parts[0]) === 'bearer') {
                $token = $parts[1];
            } else {
                return $this->jsonResponse(401, ['error' => 'Invalid token format']);
            }
        }

        if (!$token) {
            return $this->jsonResponse(401, ['error' => 'Access token required']);
        }

        try {
            $secret  = $_ENV['JWT_SECRET'] ?? 'your_secret_key';
            $decoded = JWT::decode($token, new Key($secret, 'HS256'));
            $request = $request->withAttribute('user', (array) $decoded);
        } catch (ExpiredException $e) {
            return $this->jsonResponse(403, ['error' => 'Token expired']);
        } catch (\Exception $e) {
            return $this->jsonResponse(403, ['error' => 'Invalid or expired token']);
        }

        return $handler->handle($request);
    }

    private function jsonResponse(int $status, array $data): ResponseInterface
    {
        $response = new Response();
        $response->getBody()->write(json_encode($data));
        return $response->withStatus($status)->withHeader('Content-Type', 'application/json');
    }
}
