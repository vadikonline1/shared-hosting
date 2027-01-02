<?php
// hpanel: read by SnappyMail before anything else (installed next to its
// index.php by setup-webmail.sh, which replaces @WEBMAIL_DATA@).

define('APP_DATA_FOLDER_PATH', '@WEBMAIL_DATA@/data/');

// A mailbox opened from the panel (hpanel-open.php) has a few settings less.
if (defined('HPANEL_OPEN') || isset($_COOKIE['hpanel_open'])) {
	define('APP_CONFIGURATION_NAME', 'hpanel-open.ini');
}

// SnappyMail answers 200 to a wrong password too, so the web log would not
// tell guessing from ordinary use. A failed login gets 203 instead: its page
// takes any 2xx, and the attack protection (internal/shield) counts it.
if ('POST' === ($_SERVER['REQUEST_METHOD'] ?? '')) {
	ob_start(static function (string $out): string {
		if (!headers_sent() && 200 === http_response_code() && strlen($out) < 65536) {
			$r = json_decode($out, true);
			if (is_array($r) && in_array($r['Action'] ?? '', ['Login', 'AccountSetup'], true)) {
				if (empty($r['Result'])) {
					http_response_code(203);
				} elseif ('Login' === $r['Action'] && isset($_COOKIE['hpanel_open'])) {
					// From now on with the mailbox's own password.
					setcookie('hpanel_open', '', ['expires' => 1, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Strict']);
				}
			}
		}
		return $out;
	});
}
