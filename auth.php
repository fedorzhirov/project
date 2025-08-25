<?php
session_set_cookie_params([
    'httponly' => true,
    'secure' => true, // сработает только если HTTPS есть
    'samesite' => 'Strict'
]);
session_start();

// Настройка заголовков безопасности
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'");

// Настройка обработки ошибок
error_reporting(E_ALL);
ini_set('display_errors', 0);
ini_set('log_errors', 1);
ini_set('error_log', __DIR__.'/error.log');

// Установка Content-Type в зависимости от типа запроса
if ($_SERVER['REQUEST_METHOD'] === 'POST' || isset($_GET['getApplication']) || isset($_GET['checkToken'])) {
    header("Content-Type: application/json; charset=UTF-8");
} else {
    header("Content-Type: text/html; charset=UTF-8");
}

$pdo = new PDO("mysql:host=localhost;dbname=u68548;charset=utf8", 'u68548', '2617912', [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_EMULATE_PREPARES => false
]);


// CSRF Protection
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function base64url_encode($data) {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function generate_jwt($payload, $secret) {
    $header = base64url_encode(json_encode(['typ' => 'JWT', 'alg' => 'HS256']));
    $payload = base64url_encode(json_encode($payload));
    $signature = base64url_encode(hash_hmac('sha256', "$header.$payload", $secret, true));
    return "$header.$payload.$signature";
}

function validate_jwt($jwt, $secret) {
    $parts = explode('.', $jwt);
    if (count($parts) !== 3) {
        return false;
    }
    
    try {
        $header = json_decode(base64_decode(strtr($parts[0], '-_', '+/')), true);
        $payload = json_decode(base64_decode(strtr($parts[1], '-_', '+/')), true);
        
        if (!isset($header['alg']) || $header['alg'] !== 'HS256') {
            return false;
        }
        
        $signature = base64url_encode(hash_hmac('sha256', "$parts[0].$parts[1]", $secret, true));
        if (!hash_equals($signature, $parts[2])) {
            return false;
        }
        
        return $payload;
    } catch (Exception $e) {
        return false;
    }
}
// Авторизация
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'], $_POST['password'])) {
    $login = trim($_POST['login']);
    $password = $_POST['password'];

    $stmt = $pdo->prepare("SELECT id, password_hash FROM users WHERE login = ?");
    $stmt->execute([$login]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if ($user && password_verify($password, $user['password_hash'])) {
        $payload = [
            'user_id' => $user['id'],
            'exp' => time() + 3600,
            'csrf' => $_SESSION['csrf_token']
        ];
        echo json_encode([
            'token' => generate_jwt($payload, $secret_key),
            'csrf_token' => $_SESSION['csrf_token']
        ]);
    } else {
        http_response_code(401);
        echo json_encode(['error' => 'Неверный логин или пароль']);
    }
    exit;
}

// Обновление анкеты (добавлен CSRF)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['updateApplication'])) {
    $token = $_POST['updateApplication'];
    $decoded = validate_jwt($token, $secret_key);

    if (!$decoded || $decoded['exp'] < time() || $decoded['csrf'] !== ($_POST['csrf_token'] ?? '')) {
        echo json_encode(['success' => false, 'error' => 'Invalid token']);
        exit;
    }

    $user_id = $decoded['user_id'];

    $stmt = $pdo->prepare("UPDATE applications SET full_name = ?, email = ?, phone = ?, gender = ?, biography = ? WHERE user_id = ?");
    $result = $stmt->execute([
        htmlspecialchars($_POST['full_name'] ?? '', ENT_QUOTES, 'UTF-8'),
        htmlspecialchars($_POST['email'] ?? '', ENT_QUOTES, 'UTF-8'),
        htmlspecialchars($_POST['phone'] ?? '', ENT_QUOTES, 'UTF-8'),
        htmlspecialchars($_POST['gender'] ?? '', ENT_QUOTES, 'UTF-8'),
        htmlspecialchars($_POST['biography'] ?? '', ENT_QUOTES, 'UTF-8'),
        $user_id
    ]);

    echo json_encode(['success' => $result]);
    exit;
}

// Получение анкеты (добавлено экранирование)
if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['getApplication'])) {
    $token = $_GET['getApplication'];
    $decoded = validate_jwt($token, $secret_key);

    if (!$decoded || $decoded['exp'] < time()) {
        echo json_encode(['success' => false, 'error' => 'Invalid token']);
        exit;
    }

    $user_id = $decoded['user_id'];

    $stmt = $pdo->prepare("SELECT * FROM applications WHERE user_id = ?");
    $stmt->execute([$user_id]);
    $application = $stmt->fetch(PDO::FETCH_ASSOC);

    if ($application) {
        $safe_application = array_map(function($item) {
            return htmlspecialchars($item, ENT_QUOTES, 'UTF-8');
        }, $application);
        echo json_encode(['success' => true, 'application' => $safe_application]);
    } else {
        echo json_encode(['success' => false, 'error' => 'Заявка не найдена']);
    }
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['checkToken'])) {
    $token = $_GET['checkToken'];
    $decoded = validate_jwt($token, $secret_key);
    if ($decoded && $decoded['exp'] > time()) {
        echo json_encode(['success' => true, 'user_id' => $decoded['user_id']]);
    } else {
        echo json_encode(['success' => false]);
    }
    exit;
}
?>

<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Авторизация</title>
    <link rel="stylesheet" href="styles.css">
</head>
<body>
<div class="box" id="login-box">
    <h2>Вход</h2>
    <input type="text" id="login" placeholder="Логин">
    <input type="password" id="password" placeholder="Пароль">
    <button id="loginButton">Войти</button>
    <div class="row">
        <a href="http://u68548.kubsu-dev.ru/task7/index.php" class="order-button">Заявка</a>
        <a href="http://u68548.kubsu-dev.ru/task7/admin.php" class="admin-button">Перейти в админку</a>   
    </div>
</div>

<div class="box hidden" id="protected-box">
    <h2>Добро пожаловать, <span id="user-id"></span></h2>
    <div id="application-data">
        <p><span class="data-label">ФИО:</span> <span id="app-fullname">-</span></p>
        <p><span class="data-label">Email:</span> <span id="app-email">-</span></p>
        <p><span class="data-label">Телефон:</span> <span id="app-phone">-</span></p>
        <p><span class="data-label">Пол:</span> <span id="app-gender">-</span></p>
        <p><span class="data-label">Биография:</span> <span id="app-bio">-</span></p>
    </div>
    <button id="editButton">Редактировать</button>

    <form id="edit-form" class="hidden" onsubmit="saveChanges(event)">
        <input type="hidden" id="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'] ?? '', ENT_QUOTES, 'UTF-8') ?>">
        <input type="text" id="edit-fullname" placeholder="ФИО">
        <input type="email" id="edit-email" placeholder="Email">
        <input type="text" id="edit-phone" placeholder="Телефон">
        <input type="text" id="edit-gender" placeholder="Пол">
        <textarea id="edit-bio" placeholder="Биография"></textarea>
        <button type="submit">Сохранить</button>
    </form>

<button class="logout">Выйти</button>
</div>
<script src="app.js"></script>
</body>
</html>