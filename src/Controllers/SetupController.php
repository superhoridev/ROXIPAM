<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Branding;
use App\Support\Database;
use App\Support\Http;
use App\Support\Setup;

/** First-run page: creates the first admin account, then locks for good. */
final class SetupController
{
    public function show(): void
    {
        if (Setup::adminExists()) {
            $this->locked();
        }
        $this->render();
    }

    public function store(): void
    {
        if (Setup::adminExists()) {
            $this->locked();
        }
        $token = (string) ($_SESSION['setup_csrf'] ?? '');
        if ($token === '' || !hash_equals($token, (string) ($_POST['csrf'] ?? ''))) {
            $this->render('Your session expired; please submit the form again.', 403);
        }

        $username = trim((string) ($_POST['username'] ?? ''));
        $email = trim((string) ($_POST['email'] ?? ''));
        $password = (string) ($_POST['password'] ?? '');
        $confirm = (string) ($_POST['password_confirm'] ?? '');

        $required = (string) env('SETUP_TOKEN', '');
        $error = match (true) {
            $required !== '' && !hash_equals($required, (string) ($_POST['setup_token'] ?? '')) => 'The setup token is wrong.',
            !preg_match('/^[A-Za-z0-9_.@-]{1,64}$/', $username) => 'Username: 1-64 letters, digits or _ . @ -',
            $email !== '' && (strlen($email) > 191 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) => 'That email address is not valid.',
            strlen($password) < 8 => 'The password must be at least 8 characters.',
            strlen($password) > 1024 => 'The password is too long.',
            !hash_equals($password, $confirm) => 'The passwords do not match.',
            default => '',
        };
        if ($error !== '') {
            $this->render($error, 422, $username, $email);
        }

        $hash = password_hash($password, PASSWORD_BCRYPT);
        $user = Setup::withLock('setup', 10, static function () use ($username, $email, $hash): ?array {
            if (Setup::adminExists()) {
                return null;
            }
            if (Database::get('SELECT id FROM users WHERE username = ?', [$username])) {
                return ['taken' => true];
            }
            $id = Database::run(
                "INSERT INTO users (username, password_hash, role, email) VALUES (?, ?, 'admin', ?)",
                [$username, $hash, $email !== '' ? $email : null]
            )->lastInsertRowid;
            return Database::get('SELECT * FROM users WHERE id = ?', [$id]);
        });
        if ($user === null) {
            $this->locked();
        }
        if (isset($user['taken'])) {
            $this->render('That username belongs to an existing account; choose another.', 422, '', $email);
        }

        unset($_SESSION['setup_csrf']);
        session_regenerate_id(true);
        Auth::login($user);
        Audit::log((int) $user['id'], $user['username'], 'setup.admin_created', $user['username'], ['ip' => Http::ip()]);
        header('Location: /', true, 303);
        exit;
    }

    private function locked(): never
    {
        header('Location: /login', true, 303);
        exit;
    }

    private function render(string $error = '', int $status = 200, string $username = '', string $email = ''): never
    {
        if (empty($_SESSION['setup_csrf'])) {
            $_SESSION['setup_csrf'] = bin2hex(random_bytes(32));
        }
        $branding = Branding::all();
        $payload = Branding::publicPayload();
        $payload['title'] = 'First-run setup - ' . $branding['site_name'];
        http_response_code($status);
        header('Cache-Control: no-store');
        echo render('setup/admin', [
            'branding' => $branding,
            'payload' => $payload,
            'csrf' => $_SESSION['setup_csrf'],
            'needsToken' => (string) env('SETUP_TOKEN', '') !== '',
            'error' => $error,
            'username' => $username,
            'email' => $email,
        ]);
        exit;
    }
}
