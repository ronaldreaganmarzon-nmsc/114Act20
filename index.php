<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Slim\Factory\AppFactory;
use Slim\Routing\RouteCollectorProxy;
use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Firebase\JWT\JWT;
use App\Database;
use App\Middleware\AuthMiddleware;
use App\Middleware\AuthMiddlewareForLogout;

// =====================
// LOAD ENVIRONMENT
// =====================
$dotenv = Dotenv\Dotenv::createImmutable(__DIR__);
$dotenv->safeLoad();

// =====================
// CORS (set at PHP level so all responses — including errors — carry headers)
// =====================
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

// =====================
// SLIM APP BOOTSTRAP
// =====================
$app = AppFactory::create();

// Auto-detect base path so the API works whether accessed at / or /slimPhp/
$scriptDir = str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME']));
$basePath  = strtolower(rtrim($scriptDir, '/'));
if ($basePath) {
    $app->setBasePath($basePath);
}

$app->addBodyParsingMiddleware();
$app->addRoutingMiddleware();

// =====================
// HELPER
// =====================
function validateTableName(string $entity): bool
{
    return (bool) preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $entity);
}

// =====================
// ROOT ENDPOINT
// =====================
$app->get('/', function (Request $request, Response $response): Response {
    $data = [
        'message'   => 'Welcome to Bag API',
        'version'   => '1.0.0',
        'endpoints' => [
            'auth' => ['/api/register', '/api/login', '/api/logout'],
            'crud' => ['/api/{entity}', '/api/{entity}/{id}'],
        ],
    ];
    $response->getBody()->write(json_encode($data));
    return $response->withHeader('Content-Type', 'application/json');
});

// =====================
// AUTHENTICATION ROUTES
// =====================

/** Register a new user */
$app->post('/api/register', function (Request $request, Response $response): Response {
    try {
        $data     = (array) $request->getParsedBody();
        $username = trim($data['username'] ?? '');
        $email    = trim($data['email']    ?? '');
        $password = $data['password']      ?? '';

        if (!$username || !$email || !$password) {
            $response->getBody()->write(json_encode(['error' => 'Username, email, and password are required']));
            return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
        }

        $conn = Database::getConnection();

        $stmt = $conn->prepare('SELECT id FROM users WHERE email = ? OR username = ?');
        $stmt->execute([$email, $username]);
        if ($stmt->fetch()) {
            $response->getBody()->write(json_encode(['error' => 'User already exists']));
            return $response->withStatus(409)->withHeader('Content-Type', 'application/json');
        }

        $hashedPassword = password_hash($password, PASSWORD_BCRYPT, ['cost' => 10]);

        $stmt = $conn->prepare('INSERT INTO users (username, email, password) VALUES (?, ?, ?)');
        $stmt->execute([$username, $email, $hashedPassword]);
        $userId = (int) $conn->lastInsertId();

        $response->getBody()->write(json_encode([
            'message' => 'User registered successfully',
            'userId'  => $userId,
        ]));
        return $response->withStatus(201)->withHeader('Content-Type', 'application/json');
    } catch (Exception $e) {
        error_log('Register error: ' . $e->getMessage());
        $response->getBody()->write(json_encode(['error' => $e->getMessage()]));
        return $response->withStatus(500)->withHeader('Content-Type', 'application/json');
    }
});

/** Login user and return JWT token */
$app->post('/api/login', function (Request $request, Response $response): Response {
    try {
        $data     = (array) $request->getParsedBody();
        $email    = trim($data['email']    ?? '');
        $password = $data['password']      ?? '';

        if (!$email || !$password) {
            $response->getBody()->write(json_encode(['error' => 'Email and password are required']));
            return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
        }

        $conn = Database::getConnection();

        $stmt = $conn->prepare('SELECT * FROM users WHERE email = ?');
        $stmt->execute([$email]);
        $user = $stmt->fetch();

        if (!$user || !password_verify($password, $user['password'])) {
            $response->getBody()->write(json_encode(['error' => 'Invalid email or password']));
            return $response->withStatus(401)->withHeader('Content-Type', 'application/json');
        }

        $secret  = $_ENV['JWT_SECRET'] ?? 'your_secret_key';
        $payload = [
            'id'       => (int) $user['id'],
            'email'    => $user['email'],
            'username' => $user['username'],
            'exp'      => time() + 86400, // 24 hours
        ];
        $token = JWT::encode($payload, $secret, 'HS256');

        $response->getBody()->write(json_encode([
            'message' => 'Login successful',
            'token'   => $token,
            'user'    => [
                'id'       => (int) $user['id'],
                'username' => $user['username'],
                'email'    => $user['email'],
            ],
        ]));
        return $response->withStatus(200)->withHeader('Content-Type', 'application/json');
    } catch (Exception $e) {
        error_log('Login error: ' . $e->getMessage());
        $response->getBody()->write(json_encode(['error' => $e->getMessage()]));
        return $response->withStatus(500)->withHeader('Content-Type', 'application/json');
    }
});

/** Logout — token invalidated on client side */
$app->post('/api/logout', function (Request $request, Response $response): Response {
    $response->getBody()->write(json_encode(['message' => 'Logout successful']));
    return $response->withStatus(200)->withHeader('Content-Type', 'application/json');
})->add(new AuthMiddlewareForLogout());

// =====================
// CRUD ROUTES (JWT required)
// =====================
$app->group('/api', function (RouteCollectorProxy $group): void {

    /** GET all records from a table */
    $group->get('/{entity}', function (Request $request, Response $response, array $args): Response {
        try {
            $entity = $args['entity'];
            if (!validateTableName($entity)) {
                $response->getBody()->write(json_encode(['error' => 'Invalid table name']));
                return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
            }

            $conn  = Database::getConnection();
            $stmt  = $conn->query("SELECT * FROM `{$entity}`");
            $rows  = $stmt->fetchAll();

            $response->getBody()->write(json_encode($rows));
            return $response->withStatus(200)->withHeader('Content-Type', 'application/json');
        } catch (Exception $e) {
            error_log('Get all error: ' . $e->getMessage());
            $response->getBody()->write(json_encode(['error' => $e->getMessage()]));
            return $response->withStatus(500)->withHeader('Content-Type', 'application/json');
        }
    });

    /** GET single record by id */
    $group->get('/{entity}/{id:[0-9]+}', function (Request $request, Response $response, array $args): Response {
        try {
            $entity = $args['entity'];
            $id     = (int) $args['id'];

            if (!validateTableName($entity)) {
                $response->getBody()->write(json_encode(['error' => 'Invalid table name']));
                return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
            }

            $conn = Database::getConnection();
            $stmt = $conn->prepare("SELECT * FROM `{$entity}` WHERE id = ?");
            $stmt->execute([$id]);
            $row  = $stmt->fetch();

            if (!$row) {
                $response->getBody()->write(json_encode(['error' => 'Record not found']));
                return $response->withStatus(404)->withHeader('Content-Type', 'application/json');
            }

            $response->getBody()->write(json_encode($row));
            return $response->withStatus(200)->withHeader('Content-Type', 'application/json');
        } catch (Exception $e) {
            error_log('Get single error: ' . $e->getMessage());
            $response->getBody()->write(json_encode(['error' => $e->getMessage()]));
            return $response->withStatus(500)->withHeader('Content-Type', 'application/json');
        }
    });

    /** POST — create new record */
    $group->post('/{entity}', function (Request $request, Response $response, array $args): Response {
        try {
            $entity = $args['entity'];
            if (!validateTableName($entity)) {
                $response->getBody()->write(json_encode(['error' => 'Invalid table name']));
                return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
            }

            $data    = (array) $request->getParsedBody();
            $columns = implode(', ', array_map(fn ($k) => "`{$k}`", array_keys($data)));
            $placeholders = implode(', ', array_fill(0, count($data), '?'));

            $conn = Database::getConnection();
            $stmt = $conn->prepare("INSERT INTO `{$entity}` ({$columns}) VALUES ({$placeholders})");
            $stmt->execute(array_values($data));
            $recordId = (int) $conn->lastInsertId();

            $response->getBody()->write(json_encode([
                'message' => 'Record created',
                'id'      => $recordId,
                'data'    => $data,
            ]));
            return $response->withStatus(201)->withHeader('Content-Type', 'application/json');
        } catch (Exception $e) {
            error_log('Create error: ' . $e->getMessage());
            $response->getBody()->write(json_encode(['error' => $e->getMessage()]));
            return $response->withStatus(500)->withHeader('Content-Type', 'application/json');
        }
    });

    /** PUT — update record by id in URL */
    $group->put('/{entity}/{id:[0-9]+}', function (Request $request, Response $response, array $args): Response {
        try {
            $entity   = $args['entity'];
            $recordId = (int) $args['id'];

            if (!validateTableName($entity)) {
                $response->getBody()->write(json_encode(['error' => 'Invalid table name']));
                return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
            }

            $data = (array) $request->getParsedBody();
            // Remove id from update data if present in body
            $updateData = array_filter($data, fn ($k) => $k !== 'id', ARRAY_FILTER_USE_KEY);

            if (empty($updateData)) {
                $response->getBody()->write(json_encode(['error' => 'No fields to update']));
                return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
            }

            $conn = Database::getConnection();

            $stmt = $conn->prepare("SELECT id FROM `{$entity}` WHERE id = ?");
            $stmt->execute([$recordId]);
            if (!$stmt->fetch()) {
                $response->getBody()->write(json_encode(['error' => 'Record not found']));
                return $response->withStatus(404)->withHeader('Content-Type', 'application/json');
            }

            $setClause = implode(', ', array_map(fn ($k) => "`{$k}` = ?", array_keys($updateData)));
            $stmt = $conn->prepare("UPDATE `{$entity}` SET {$setClause} WHERE id = ?");
            $stmt->execute(array_merge(array_values($updateData), [$recordId]));

            $response->getBody()->write(json_encode([
                'message' => 'Record updated',
                'id'      => $recordId,
                'data'    => $updateData,
            ]));
            return $response->withStatus(200)->withHeader('Content-Type', 'application/json');
        } catch (Exception $e) {
            error_log('Update error: ' . $e->getMessage());
            $response->getBody()->write(json_encode(['error' => $e->getMessage()]));
            return $response->withStatus(500)->withHeader('Content-Type', 'application/json');
        }
    });

    /** PUT — update record (id must be in request body) */
    $group->put('/{entity}', function (Request $request, Response $response, array $args): Response {
        try {
            $entity = $args['entity'];
            if (!validateTableName($entity)) {
                $response->getBody()->write(json_encode(['error' => 'Invalid table name']));
                return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
            }

            $data     = (array) $request->getParsedBody();
            $recordId = $data['id'] ?? null;

            if (!$recordId) {
                $response->getBody()->write(json_encode(['error' => 'ID is required in request body']));
                return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
            }
            $recordId = (int) $recordId;

            $conn = Database::getConnection();

            $stmt = $conn->prepare("SELECT id FROM `{$entity}` WHERE id = ?");
            $stmt->execute([$recordId]);
            if (!$stmt->fetch()) {
                $response->getBody()->write(json_encode(['error' => 'Record not found']));
                return $response->withStatus(404)->withHeader('Content-Type', 'application/json');
            }

            $updateData = array_filter($data, fn ($k) => $k !== 'id', ARRAY_FILTER_USE_KEY);
            $setClause  = implode(', ', array_map(fn ($k) => "`{$k}` = ?", array_keys($updateData)));

            $stmt = $conn->prepare("UPDATE `{$entity}` SET {$setClause} WHERE id = ?");
            $stmt->execute(array_merge(array_values($updateData), [$recordId]));

            $response->getBody()->write(json_encode([
                'message' => 'Record updated',
                'id'      => $recordId,
                'data'    => $updateData,
            ]));
            return $response->withStatus(200)->withHeader('Content-Type', 'application/json');
        } catch (Exception $e) {
            error_log('Update error: ' . $e->getMessage());
            $response->getBody()->write(json_encode(['error' => $e->getMessage()]));
            return $response->withStatus(500)->withHeader('Content-Type', 'application/json');
        }
    });

    /** DELETE — remove record (id must be in request body) */
    $group->delete('/{entity}', function (Request $request, Response $response, array $args): Response {
        try {
            $entity = $args['entity'];
            if (!validateTableName($entity)) {
                $response->getBody()->write(json_encode(['error' => 'Invalid table name']));
                return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
            }

            $data     = (array) $request->getParsedBody();
            $recordId = $data['id'] ?? null;

            if (!$recordId) {
                $response->getBody()->write(json_encode(['error' => 'ID is required in request body']));
                return $response->withStatus(400)->withHeader('Content-Type', 'application/json');
            }
            $recordId = (int) $recordId;

            $conn = Database::getConnection();

            $stmt = $conn->prepare("SELECT id FROM `{$entity}` WHERE id = ?");
            $stmt->execute([$recordId]);
            if (!$stmt->fetch()) {
                $response->getBody()->write(json_encode(['error' => 'Record not found']));
                return $response->withStatus(404)->withHeader('Content-Type', 'application/json');
            }

            $stmt = $conn->prepare("DELETE FROM `{$entity}` WHERE id = ?");
            $stmt->execute([$recordId]);

            $response->getBody()->write(json_encode([
                'message' => 'Record deleted',
                'id'      => $recordId,
            ]));
            return $response->withStatus(200)->withHeader('Content-Type', 'application/json');
        } catch (Exception $e) {
            error_log('Delete error: ' . $e->getMessage());
            $response->getBody()->write(json_encode(['error' => $e->getMessage()]));
            return $response->withStatus(500)->withHeader('Content-Type', 'application/json');
        }
    });

})->add(new AuthMiddleware());

// =====================
// ERROR HANDLING
// =====================
$customErrorHandler = function (
    Request   $request,
    Throwable $exception,
    bool      $displayErrorDetails,
    bool      $logErrors,
    bool      $logErrorDetails
) use ($app): Response {
    $response = $app->getResponseFactory()->createResponse();

    if ($exception instanceof \Slim\Exception\HttpNotFoundException) {
        $response->getBody()->write(json_encode(['error' => 'Endpoint not found']));
        return $response->withStatus(404)->withHeader('Content-Type', 'application/json');
    }

    if ($exception instanceof \Slim\Exception\HttpMethodNotAllowedException) {
        $response->getBody()->write(json_encode(['error' => 'Method not allowed']));
        return $response->withStatus(405)->withHeader('Content-Type', 'application/json');
    }

    error_log('Unhandled error: ' . $exception->getMessage());
    $response->getBody()->write(json_encode(['error' => 'Internal server error']));
    return $response->withStatus(500)->withHeader('Content-Type', 'application/json');
};

$errorMiddleware = $app->addErrorMiddleware(false, true, true);
$errorMiddleware->setDefaultErrorHandler($customErrorHandler);

$app->run();
