<?php

declare(strict_types=1);

$rest = $GLOBALS['__route']['rest'] ?? '';

$method = http_method();

$pdo = db();

/* REGISTER */

if ($rest === '/register' && $method === 'POST') {

    $body = json_body();

    $username = trim((string) ($body['username'] ?? ''));

    $password = (string) ($body['password'] ?? '');

    $fields = [];

    if ($username === '') {

        $fields['username'] = 'required';

    }

    if ($password === '') {

        $fields['password'] = 'required';

    }

    if (!empty($fields)) {

        send_error(422, 'VALIDATION', ['fields' => $fields]);

    }

    // Check whether username already exists

    $stmt = $pdo->prepare(

        'SELECT id FROM users WHERE username = ?'

    );

    $stmt->execute([$username]);

    if ($stmt->fetch()) {

        send_error(409, 'USERNAME_TAKEN');

    }

    // Public registration must not grant admin privileges

    $passwordHash = password_hash($password, PASSWORD_DEFAULT);

    try {

        $id = db_insert_and_get_id($pdo, 'users', [

            'username' => $username,

            'password_hash' => $passwordHash,

            'is_admin' => 0

        ]);

    } catch (PDOException $e) {

        if ($e->getCode() === '23000' || $e->getCode() === '23505') {

            send_error(409, 'USERNAME_TAKEN');

        }

        throw $e;

    }

    send_json(201, [

        'id' => $id,

        'username' => $username,

        'is_admin' => 0

    ]);

}

/* LOGIN */

if ($rest === '/login' && $method === 'POST') {

    $body = json_body();

    $username = trim((string) ($body['username'] ?? ''));

    $password = (string) ($body['password'] ?? '');

    $stmt = $pdo->prepare(

        'SELECT id, username, password_hash, is_admin

         FROM users

         WHERE username = ?'

    );

    $stmt->execute([$username]);

    $user = $stmt->fetch();

    if (!$user || !password_verify($password, $user['password_hash'])) {

        send_error(401, 'INVALID_CREDENTIALS');

    }

    session_regenerate_id(true);

    $_SESSION['user_id'] = (int) $user['id'];

    $_SESSION['username'] = $user['username'];

    // Session marker returned to the frontend

    $_SESSION['token'] = bin2hex(random_bytes(32));

    send_json(200, [

        'id' => (int) $user['id'],

        'username' => $user['username'],

        'is_admin' => (int) $user['is_admin'],

        'token' => $_SESSION['token']

    ]);

}

/* LOGOUT */

if ($rest === '/logout' && $method === 'POST') {

    $_SESSION = [];

    if (ini_get('session.use_cookies')) {

        $params = session_get_cookie_params();

        setcookie(

            session_name(),

            '',

            time() - 42000,

            $params['path'],

            $params['domain'],

            $params['secure'],

            $params['httponly']

        );

    }

    session_destroy();

    send_json(200, ['ok' => true]);

}

/* CURRENT USER */

if ($rest === '/me' && $method === 'GET') {

    if (empty($_SESSION['user_id'])) {

        send_error(401, 'AUTH_REQUIRED');

    }

    $stmt = $pdo->prepare(

        'SELECT id, username, is_admin

         FROM users

         WHERE id = ?'

    );

    $stmt->execute([(int) $_SESSION['user_id']]);

    $user = $stmt->fetch();

    if (!$user) {

        $_SESSION = [];

        send_error(401, 'AUTH_REQUIRED');

    }

    send_json(200, [

        'id' => (int) $user['id'],

        'username' => $user['username'],

        'is_admin' => (int) $user['is_admin']

    ]);

}

/* UNKNOWN ENDPOINT */

send_error(404, 'NOT_FOUND');
 