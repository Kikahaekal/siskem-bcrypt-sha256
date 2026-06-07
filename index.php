<?php
session_start();
include 'config.php';
include 'sha256.php';

if (isset($_SESSION['username'])) {
    header('Location: dashboard.php');
    exit;
}

$message = '';

if (isset($_POST['login'])) {
    $username = mysqli_real_escape_string($conn, trim($_POST['username']));
    $password = trim($_POST['password']);

    $query = "SELECT * FROM users WHERE username='$username' LIMIT 1";
    $result = mysqli_query($conn, $query);

    if ($result && mysqli_num_rows($result) === 1) {
        $row = mysqli_fetch_assoc($result);
        $storedPassword = $row['password'];
        $shaPassword = custom_sha256($password);

        if (strpos($storedPassword, '$2y$') === 0) {
            if (custom_bcrypt_verify($shaPassword, $storedPassword)) {
                $loginTime = time();
                $_SESSION['username'] = $username;
                $_SESSION['login_time'] = $loginTime;
                $_SESSION['token'] = custom_sha256($username . session_id() . $loginTime);
                header('Location: dashboard.php');
                exit;
            }
        } elseif ($shaPassword === $storedPassword) {
            $loginTime = time();
            $_SESSION['username'] = $username;
            $_SESSION['login_time'] = $loginTime;
            $_SESSION['token'] = custom_sha256($username . session_id() . $loginTime);
            header('Location: dashboard.php');
            exit;
        }
    }

    $message = 'Username atau password salah.';
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Login</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <div class="page-container">
        <div class="card">
            <h2>Login</h2>
            <?php if ($message !== ''): ?>
                <p class="message error"><?php echo htmlspecialchars($message); ?></p>
            <?php endif; ?>
            <form method="POST">
                <label>Username</label>
                <input type="text" name="username" required>
                <label>Password</label>
                <input type="password" name="password" required>
                <button type="submit" name="login">Login</button>
            </form>
            <p class="small">Belum punya akun? <a href="register.php">Daftar di sini</a></p>
        </div>
    </div>
</body>
</html>