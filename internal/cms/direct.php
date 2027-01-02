<?php
// Run by the panel: php direct.php <address> <directory> <action>. It loads
// WordPress like a visit does and runs helper.php. WP-CLI loads it inside a
// function, where the variables of a theme's files are not global; some
// themes stop there although the site works.
if (PHP_SAPI !== 'cli') { exit; }
$hp_url = parse_url($argv[1]);
$_SERVER['HTTP_HOST'] = $_SERVER['SERVER_NAME'] = $hp_url['host'];
$_SERVER['REQUEST_URI'] = '/';
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$_SERVER['HTTP_USER_AGENT'] = 'hpanel';
$_SERVER['SERVER_PORT'] = $hp_url['scheme'] === 'https' ? '443' : '80';
if ($hp_url['scheme'] === 'https') { $_SERVER['HTTPS'] = 'on'; }
// A plugin may end the visit (a redirect to the login page).
$hp_loaded = false;
register_shutdown_function(function () { if (!$GLOBALS['hp_loaded']) { exit(1); } });
define('WP_USE_THEMES', false);
define('DISABLE_WP_CRON', true);
// The panel's own maintenance page does not stop the panel.
$GLOBALS['wp_filter']['enable_maintenance_mode'][10]['hpanel'] = ['function' => function () { return false; }, 'accepted_args' => 0];
require $argv[2] . '/wp-load.php';

if (!class_exists('WP_CLI', false)) {
	// What helper.php uses of it.
	class WP_CLI {
		static function log($m) { echo $m, "\n"; }
		static function success($m) { echo 'Success: ', $m, "\n"; }
		static function error($m) { echo 'Error: ', $m, "\n"; exit(1); }
	}
}
$hp_loaded = true;
while (ob_get_level()) { ob_end_clean(); }
$args = [$argv[3]];
require __DIR__ . '/helper.php';
