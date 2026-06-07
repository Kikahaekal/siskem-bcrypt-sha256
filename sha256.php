<?php
function rightRotate($value, $bits)
{
    return (($value >> $bits) | ($value << (32 - $bits))) & 0xFFFFFFFF;
}

function custom_generate_salt($length = 22)
{
    $chars = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    $salt = '';

    for ($i = 0; $i < $length; $i++) {
        $salt .= $chars[mt_rand(0, strlen($chars) - 1)];
    }

    return $salt;
}

function custom_bcrypt_base64_encode($input)
{
    $alphabet = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    $output = '';
    $i = 0;
    $length = strlen($input);

    while ($i < $length) {
        $value = ord($input[$i++]);
        $output .= $alphabet[$value & 0x3f];

        if ($i < $length) {
            $value |= ord($input[$i]) << 8;
            $output .= $alphabet[($value >> 6) & 0x3f];
            $i++;

            if ($i < $length) {
                $value |= ord($input[$i]) << 16;
                $output .= $alphabet[($value >> 12) & 0x3f];
                $output .= $alphabet[($value >> 18) & 0x3f];
                $i++;
            } else {
                $output .= $alphabet[($value >> 12) & 0x3f];
            }
        }
    }

    return $output;
}

function custom_constant_time_compare($a, $b)
{
    $length = strlen($a);
    if ($length !== strlen($b)) {
        return false;
    }

    $result = 0;
    for ($i = 0; $i < $length; $i++) {
        $result |= ord($a[$i]) ^ ord($b[$i]);
    }

    return $result === 0;
}

function custom_bcrypt($message, $salt = null, $cost = 10)
{
    if ($salt === null) {
        $salt = custom_generate_salt();
    }

    $salt = substr($salt, 0, 22);
    $rounds = 1 << $cost;
    $hash = $message;

    for ($i = 0; $i < $rounds; $i++) {
        $hash = custom_sha256($hash . $salt);
    }

    $raw = pack('H*', $hash);
    $encoded = custom_bcrypt_base64_encode($raw);
    $encoded = substr($encoded, 0, 31);

    return '$2y$' . str_pad($cost, 2, '0', STR_PAD_LEFT) . '$' . $salt . $encoded;
}

function custom_bcrypt_verify($message, $hash)
{
    if (substr($hash, 0, 4) !== '$2y$') {
        return false;
    }

    $cost = intval(substr($hash, 4, 2));
    $salt = substr($hash, 7, 22);
    $expected = custom_bcrypt($message, $salt, $cost);

    return custom_constant_time_compare($expected, $hash);
}

function custom_sha256($message)
{
    $h = array(
        0x6a09e667,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19
    );

    $k = array(
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    );

    $messageLength = strlen($message) * 8;
    $message .= chr(0x80);

    while ((strlen($message) * 8) % 512 != 448) {
        $message .= chr(0x00);
    }

    $message .= pack('N2', 0, $messageLength);
    $chunks = str_split($message, 64);

    foreach ($chunks as $chunk) {
        $w = array();

        for ($i = 0; $i < 16; $i++) {
            $w[$i] = unpack('N', substr($chunk, $i * 4, 4))[1];
        }

        for ($i = 16; $i < 64; $i++) {
            $s0 =
                rightRotate($w[$i - 15], 7) ^
                rightRotate($w[$i - 15], 18) ^
                ($w[$i - 15] >> 3);

            $s1 =
                rightRotate($w[$i - 2], 17) ^
                rightRotate($w[$i - 2], 19) ^
                ($w[$i - 2] >> 10);

            $w[$i] = (
                $w[$i - 16] +
                $s0 +
                $w[$i - 7] +
                $s1
            ) & 0xFFFFFFFF;
        }

        $a = $h[0];
        $b = $h[1];
        $c = $h[2];
        $d = $h[3];
        $e = $h[4];
        $f = $h[5];
        $g = $h[6];
        $hh = $h[7];

        for ($i = 0; $i < 64; $i++) {
            $S1 =
                rightRotate($e, 6) ^
                rightRotate($e, 11) ^
                rightRotate($e, 25);

            $ch =
                ($e & $f) ^
                ((~$e) & $g);

            $temp1 = (
                $hh +
                $S1 +
                $ch +
                $k[$i] +
                $w[$i]
            ) & 0xFFFFFFFF;

            $S0 =
                rightRotate($a, 2) ^
                rightRotate($a, 13) ^
                rightRotate($a, 22);

            $maj =
                ($a & $b) ^
                ($a & $c) ^
                ($b & $c);

            $temp2 = ($S0 + $maj) & 0xFFFFFFFF;
            $hh = $g;
            $g = $f;
            $f = $e;
            $e = ($d + $temp1) & 0xFFFFFFFF;
            $d = $c;
            $c = $b;
            $b = $a;
            $a = ($temp1 + $temp2) & 0xFFFFFFFF;
        }

        $h[0] = ($h[0] + $a) & 0xFFFFFFFF;
        $h[1] = ($h[1] + $b) & 0xFFFFFFFF;
        $h[2] = ($h[2] + $c) & 0xFFFFFFFF;
        $h[3] = ($h[3] + $d) & 0xFFFFFFFF;
        $h[4] = ($h[4] + $e) & 0xFFFFFFFF;
        $h[5] = ($h[5] + $f) & 0xFFFFFFFF;
        $h[6] = ($h[6] + $g) & 0xFFFFFFFF;
        $h[7] = ($h[7] + $hh) & 0xFFFFFFFF;
    }

    $hash = '';
    foreach ($h as $value) {
        $hash .= str_pad(dechex($value), 8, '0', STR_PAD_LEFT);
    }

    return $hash;
}
?>