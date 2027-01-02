<?php
// hpanel: signs in to SnappyMail a mailbox opened from the panel, installed
// next to its index.php as hpanel-open.php. The panel's page posts the address
// and a temporary password (internal/mail/webmail.go) that Dovecot takes only
// from this server.

header('Cache-Control: no-store');
header('Content-Type: text/html; charset=utf-8');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");

function hpanel_page(int $code, string $head, string $text): never
{
	http_response_code($code);
	echo '<!doctype html><html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
		'<meta name="color-scheme" content="light dark"><title>Webmail</title>', $head, '</head><body><p>', $text, '</p></body></html>';
	exit;
}

$email = $_POST['email'] ?? '';
$pass = $_POST['pass'] ?? '';
if ('POST' !== ($_SERVER['REQUEST_METHOD'] ?? '') || !is_string($email) || !is_string($pass)) {
	header('Location: ./');
	exit;
}
// Ordinary passwords belong in SnappyMail's own form, which is protected
// against being posted from another site.
$ok = (bool) preg_match('/^hp1-[A-Za-z0-9_-]{43}$/D', $pass);
if ($ok) {
	define('HPANEL_OPEN', true);
	$_ENV['SNAPPYMAIL_INCLUDE_AS_API'] = true;
	$_SERVER['SCRIPT_NAME'] = '/index.php'; // SnappyMail's addresses start there
	require __DIR__ . '/index.php';
	$ok = false;
	RainLoop\Api::Config(); // loads the class: SnappyMail also calls it "API"
	// Dovecot looks for a changed password file once a second.
	for ($i = 0; $i < 2 && !$ok; ++$i) {
		$i && sleep(1);
		try {
			(new RainLoop\Actions())->LoginProcess($email, new SnappyMail\SensitiveString($pass));
			$ok = true;
		} catch (Throwable $e) {
			error_log('hpanel-open: ' . $e->getMessage());
		}
	}
}
if (!$ok) {
	// 203: counted as a wrong password by the attack protection.
	hpanel_page(203, '', 'Căsuța nu a putut fi deschisă. Închide pagina și apasă din nou „Deschide” în panel.');
}
setcookie('hpanel_open', '1', ['expires' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Strict']);
// Not a redirect: coming from the panel's address, the browser would leave out
// the SameSite=Strict cookies set here.
hpanel_page(200, '<meta http-equiv="refresh" content="0;url=./">', '<a href="./">Se deschide căsuța…</a>');
