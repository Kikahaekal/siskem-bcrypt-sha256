<?php
include 'config.php';
include 'sha256.php';

$message = '';

if (isset($_POST['register'])) {
    $username = mysqli_real_escape_string($conn, trim($_POST['username']));
    $password = trim($_POST['password']);

    if ($username === '' || $password === '') {
        $message = 'Username dan password harus diisi.';
    } else {
        $shaPassword = custom_sha256($password);
        $hashedPassword = custom_bcrypt($shaPassword);

        $query = "INSERT INTO users(username, password)
                  VALUES('$username', '$hashedPassword')";

        if (mysqli_query($conn, $query)) {
            $message = 'Register berhasil. Silakan login.';
        } else {
            $message = 'Gagal register. Username mungkin sudah terdaftar.';
        }
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Register</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <div class="page-container">
        <div class="card">
            <h2>Register</h2>
            <?php if ($message !== ''): ?>
                <p class="message error"><?php echo htmlspecialchars($message); ?></p>
            <?php endif; ?>
            <form method="POST">
                <label>Username</label>
                <input type="text" name="username" required>
                <label>Password</label>
                <input type="password" name="password" required>
                <button type="submit" name="register">Register</button>
            </form>
            <p class="small">Sudah punya akun? <a href="index.php">Login</a></p>
        </div>
    </div>
</body>
</html>