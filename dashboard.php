<?php
session_start();
include 'sha256.php';

if (!isset($_SESSION['username'], $_SESSION['token'], $_SESSION['login_time'])) {
    header('Location: index.php');
    exit;
}

$expectedToken = custom_sha256(
    $_SESSION['username'] .
    session_id() .
    $_SESSION['login_time']
);

if (!custom_constant_time_compare($expectedToken, $_SESSION['token'])) {
    session_unset();
    session_destroy();
    header('Location: index.php');
    exit;
}

$username = htmlspecialchars($_SESSION['username']);
?>

<!DOCTYPE html>
<html>
<head>
    <title>Dashboard</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <div class="page-container">
        <div class="card dashboard-card">
            <h2>Dashboard</h2>
            <p>Selamat datang, <?php echo $username; ?>!</p>
            <p>Ini adalah halaman dashboard sederhana.</p>
            <form method="POST" action="logout.php">
                <button type="submit">Logout</button>
            </form>
        </div>
    </div>
</body>
</html>