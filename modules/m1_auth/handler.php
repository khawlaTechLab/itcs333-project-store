// name of student:zainab mohamed saeed id:202307226
<?php
//enable strict type to check 
declare(strict_types=1);

/**

 * ITCS333 Project - m1_auth handler.

 * Implements /api/auth/register, /api/auth/login, /api/auth/logout, /api/auth/me

 * per contracts/auth.md using db() and src/http.php helpers.

 */
// this to get remaining API routes after 
//  api/auth/register -} /register 
$rest = $GLOBALS['__route']['rest'] ?? '';
// get the http  Rquest method (GET, POST, PUT, DELETE)
$method = http_method();
//get the database connection with PDO object
$pdo = db();

/* =========================

   1. REGISTER (POST /api/auth/register)

========================= */
// check  if reguest is for register and method is POST
if ($rest === '/register' && $method === 'POST') {
// read the JSON body of the request that sent by user
    $body = json_body();

    $fields = [];

    if (!isset($body['username']) || !is_string($body['username'])) {

        $fields['username'] = 'required';

        $username = '';

    } else {

        $username = trim($body['username']);

        if ($username === '') {

            $fields['username'] = 'required';

        } elseif (strlen($username) > 50) {

            $fields['username'] = 'too_long';

        }

    }

    if (!isset($body['password']) || !is_string($body['password'])) {

        $fields['password'] = 'required';

        $password = '';

    } else {

        $password = $body['password'];

        if ($password === '') {

            $fields['password'] = 'required';

        }

    }

    $rawAdmin = $body['is_admin'] ?? 0;

    if (!in_array($rawAdmin, [0, '0'], true)) {

        $fields['is_admin'] = 'invalid';

    }

    if (!empty($fields)) {

        send_error(422, 'VALIDATION', ['fields' => $fields]);

    }

    $stmt = $pdo->prepare('SELECT id FROM users WHERE username = ?');

    $stmt->execute([$username]);

    if ($stmt->fetch()) {

        send_error(409, 'USERNAME_TAKEN');

    }

    $passwordHash = password_hash($password, PASSWORD_DEFAULT);

    try {

        $id = db_insert_and_get_id($pdo, 'users', [

            'username' => $username,

            'password_hash' => $passwordHash,

            'is_admin' => 0,

        ]);

    } catch (PDOException $e) {

        $check = $pdo->prepare('SELECT id FROM users WHERE username = ?');

        $check->execute([$username]);

        if ($check->fetch()) {

            send_error(409, 'USERNAME_TAKEN');

        }

        throw $e;

    }

    send_json(201, [

        'id' => $id,

        'username' => $username,

        'is_admin' => 0,

    ]);

}

/* =========================

   2. LOGIN (POST /api/auth/login)

========================= */

if ($rest === '/login' && $method === 'POST') {

    $body = json_body();

    $username = (isset($body['username']) && is_string($body['username']))

        ? trim($body['username'])

        : '';

    $password = (isset($body['password']) && is_string($body['password']))

        ? $body['password']

        : '';

    if ($username === '' || $password === '') {

        send_error(401, 'INVALID_CREDENTIALS');

    }

    $stmt = $pdo->prepare(

        'SELECT id, username, password_hash, is_admin FROM users WHERE username = ?'

    );

    $stmt->execute([$username]);

    $user = $stmt->fetch();

    if (!$user || !password_verify($password, (string) $user['password_hash'])) {

        send_error(401, 'INVALID_CREDENTIALS');

    }

    session_regenerate_id(true);

    $_SESSION['user_id'] = (int) $user['id'];

    $_SESSION['username'] = (string) $user['username'];

    $_SESSION['is_admin'] = (int) $user['is_admin'];

    $token = bin2hex(random_bytes(32));

    $_SESSION['token'] = $token;

    send_json(200, [

        'id' => (int) $user['id'],

        'username' => (string) $user['username'],

        'is_admin' => (int) $user['is_admin'],

        'token' => $token,

    ]);

}

/* =========================

   3. LOGOUT (POST /api/auth/logout)

========================= */

if ($rest === '/logout' && $method === 'POST') {

    $_SESSION = [];

    if (session_status() === PHP_SESSION_ACTIVE) {

        if (ini_get('session.use_cookies')) {

            $params = session_get_cookie_params();

            setcookie(

                session_name(),

                '',

                time() - 42000,

                $params['path'],

                $params['domain'],

                (bool) $params['secure'],

                (bool) $params['httponly']

            );

        }

        session_destroy();

    }

    send_json(200, ['ok' => true]);

}

/* =========================

   4. ME (GET /api/auth/me)

========================= */

if ($rest === '/me' && $method === 'GET') {

    if (empty($_SESSION['user_id'])) {

        send_error(401, 'AUTH_REQUIRED');

    }

    $stmt = $pdo->prepare(

        'SELECT id, username, is_admin FROM users WHERE id = ?'

    );

    $stmt->execute([(int) $_SESSION['user_id']]);

    $user = $stmt->fetch();

    if (!$user) {

        $_SESSION = [];

        send_error(401, 'AUTH_REQUIRED');

    }

    send_json(200, [

        'id' => (int) $user['id'],

        'username' => (string) $user['username'],

        'is_admin' => (int) $user['is_admin'],

    ]);

}

/* =========================

   5. NOT FOUND

========================= */

send_error(404, 'NOT_FOUND');
 // the end