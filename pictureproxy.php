<?php
if ((isset($_GET['url'])) && (strpos($_GET['url'], 'http') === 0)) {
    // SSRF protection: block requests to private/internal IPs
    $parsed = parse_url($_GET['url']);
    $host = $parsed['host'] ?? '';
    $ip = gethostbyname($host);
    if ($ip === $host || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE | FILTER_FLAG_NO_LOOPBACK) === false) {
        echo "Invalid request: blocked private/internal address";
        exit;
    }

    $headers = get_headers($_GET['url'], 1);
    if (isset($headers['Content-Type']) && strpos($headers['Content-Type'], 'image/') !== false) {
        $context = stream_context_create([
            'http' => [
                'timeout' => 30,
            ],
            "ssl" => [
                "verify_peer" => false,
                "verify_peer_name" => false,
            ],
        ]);
        $image = file_get_contents($_GET['url'], false, $context);
        header("Content-type: image/jpeg");
        echo $image;
    } else {
        echo "Invalid request: not an image file";
    }
} else {
    echo "Invalid request";
}
