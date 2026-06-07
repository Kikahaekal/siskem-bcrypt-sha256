<?php

$conn = mysqli_connect(
    "localhost",
    "root",
    "",
    "sistem_keamanan"
);

if (!$conn) {
    die("Koneksi gagal");
}
?>