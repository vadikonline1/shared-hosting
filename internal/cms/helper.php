<?php
// Run by the panel: wp eval-file helper.php <action>, or direct.php, with in.json and
// out.json next to this file.
if (PHP_SAPI !== 'cli' || !class_exists('WP_CLI', false)) { exit; }

$hp_in = json_decode((string) @file_get_contents(__DIR__ . '/in.json'), true) ?: [];
$hp_do = $args[0] ?? 'info';
require_once ABSPATH . 'wp-admin/includes/admin.php';
global $wpdb, $wp_rewrite, $wp_version, $wp_local_package;

$hp_fail = function ($m) { WP_CLI::error(is_wp_error($m) ? wp_strip_all_tags($m->get_error_message()) : $m); };
$hp_admins = function ($except) {
	return array_diff(array_map('intval', get_users(['role' => 'administrator', 'fields' => 'ID'])), [$except]);
};

switch ($hp_do) {
case 'info':
	if (empty($hp_in['quick'])) {
		// The premium plugins add their own updates here.
		delete_site_transient('update_core');
		delete_site_transient('update_plugins');
		delete_site_transient('update_themes');
		wp_version_check([], true);
		wp_update_plugins();
		wp_update_themes();
	}
	$slug = function ($f) { return strpos($f, '/') !== false ? dirname($f) : basename($f, '.php'); };
	$text = function ($s, $n = 300) { return mb_substr(trim(html_entity_decode(wp_strip_all_tags((string) $s), ENT_QUOTES, 'UTF-8')), 0, $n); };
	$out = [
		'version' => $wp_version, 'locale' => get_locale(), 'package' => $wp_local_package ?: 'en_US', 'php' => PHP_VERSION,
		'db' => $wpdb->db_version(), 'url' => home_url('/'), 'multisite' => is_multisite(), 'update' => '',
		'plugins' => [], 'mu' => [], 'dropins' => array_keys(get_dropins()), 'themes' => [], 'users' => [], 'roles' => [],
		'langs' => array_values(get_available_languages()), 'lang_updates' => count(wp_get_translation_updates()),
	];
	foreach ((array) (get_site_transient('update_core')->updates ?? []) as $u) {
		if (($u->response ?? '') === 'upgrade' && version_compare($u->current, $wp_version, '>') && version_compare($u->current, $out['update'] ?: '0', '>')) {
			$out['update'] = $u->current;
		}
	}

	$up = get_site_transient('update_plugins');
	// WPBakery announces versions that it gives only with a licence.
	$vc = false;
	try {
		$vc = function_exists('vc_license') && is_callable([vc_license(), 'getLicenseKey']) && !vc_license()->getLicenseKey();
	} catch (Throwable $e) {}
	$auto = (array) get_site_option('auto_update_plugins', []);
	foreach (get_plugins() as $f => $p) {
		$n = $up->response[$f] ?? null;
		$out['plugins'][] = [
			'slug' => $slug($f), 'name' => $text($p['Name']), 'version' => $text($p['Version'], 40), 'author' => $text($p['Author'], 80),
			'about' => $text($p['Description']), 'active' => is_plugin_active($f), 'auto' => in_array($f, $auto, true),
			'new' => $n ? $text($n->new_version ?? '', 40) : '', 'locked' => $n && (empty($n->package) || ($vc && $f === 'js_composer/js_composer.php')),
			'known' => $n || isset($up->no_update[$f]),
		];
	}
	foreach (get_mu_plugins() as $f => $p) {
		$out['mu'][] = $text($p['Name'] ?: $f);
	}

	$up = get_site_transient('update_themes');
	$auto = (array) get_site_option('auto_update_themes', []);
	foreach (wp_get_themes(['errors' => null]) as $s => $t) {
		$n = $up->response[$s] ?? null;
		$out['themes'][] = [
			'slug' => (string) $s, 'name' => $text($t->get('Name')), 'version' => $text($t->get('Version'), 40), 'author' => $text($t->get('Author'), 80),
			'about' => $text($t->get('Description')), 'active' => $s === get_stylesheet(), 'auto' => in_array($s, $auto, true),
			'parent' => $t->parent() ? $t->get_template() : '', 'used' => $s === get_template() && $s !== get_stylesheet(),
			'new' => $n ? $text($n['new_version'] ?? '', 40) : '', 'locked' => $n && empty($n['package']), 'error' => $t->errors() ? $text($t->errors()->get_error_message()) : '',
			'known' => $n || isset($up->no_update[$s]),
		];
	}

	foreach (wp_roles()->get_names() as $k => $n) {
		$out['roles'][] = ['key' => (string) $k, 'name' => $text(translate_user_role($n), 60)];
	}
	$q = new WP_User_Query(['number' => 200, 'orderby' => 'ID', 'count_total' => true]);
	$out['user_count'] = (int) $q->get_total();
	$users = $q->get_results();
	// The administrators are always shown, also on a site with many customers.
	$seen = wp_list_pluck($users, 'ID');
	foreach (get_users(['role' => 'administrator', 'number' => 100]) as $u) {
		if (!in_array($u->ID, $seen)) { array_unshift($users, $u); }
	}
	$posts = $users ? count_many_users_posts(wp_list_pluck($users, 'ID'), ['post', 'page']) : [];
	foreach ($users as $u) {
		$out['users'][] = ['id' => (int) $u->ID, 'login' => $u->user_login, 'email' => $u->user_email, 'name' => $text($u->display_name, 80),
			'role' => (string) (array_values($u->roles)[0] ?? ''), 'posts' => (int) ($posts[$u->ID] ?? 0)];
	}

	$o = [];
	foreach (['blogname', 'blogdescription', 'admin_email', 'timezone_string', 'date_format', 'time_format', 'start_of_week', 'posts_per_page', 'blog_public',
		'users_can_register', 'default_role', 'default_comment_status', 'permalink_structure', 'show_on_front', 'page_on_front', 'page_for_posts'] as $k) {
		$o[$k] = (string) get_option($k);
	}
	foreach (['blogname', 'blogdescription'] as $k) { $o[$k] = html_entity_decode($o[$k], ENT_QUOTES, 'UTF-8'); }
	if ($o['timezone_string'] === '') { $o['timezone_string'] = wp_timezone_string(); }
	$out['options'] = $o;
	$out['pages'] = [];
	foreach (get_posts(['post_type' => 'page', 'post_status' => 'publish', 'numberposts' => 200, 'orderby' => 'title', 'order' => 'ASC']) as $p) {
		$out['pages'][] = ['id' => (int) $p->ID, 'title' => $text($p->post_title, 100) ?: '#' . $p->ID];
	}
	$out['zones'] = timezone_identifiers_list();

	$n = function ($sql) use ($wpdb) { return (int) $wpdb->get_var($sql); };
	$c = wp_count_comments();
	$posts = wp_count_posts(); $pages = wp_count_posts('page');
	$like = $wpdb->esc_like('_transient_timeout_') . '%';
	$out['counts'] = [
		'posts' => (int) ($posts->publish ?? 0), 'pages' => (int) ($pages->publish ?? 0), 'media' => array_sum((array) wp_count_attachments()),
		'comments' => (int) $c->approved, 'pending' => (int) $c->moderated, 'spam' => (int) $c->spam + (int) $c->trash,
		'revisions' => $n("SELECT COUNT(*) FROM $wpdb->posts WHERE post_type='revision'"),
		'trash' => $n("SELECT COUNT(*) FROM $wpdb->posts WHERE post_status IN ('trash','auto-draft')"),
		'transients' => $n($wpdb->prepare("SELECT COUNT(*) FROM $wpdb->options WHERE option_name LIKE %s AND option_value < %d", $like, time())),
		'cron_late' => count(array_filter(array_keys((array) _get_cron_array()), function ($t) { return is_int($t) && $t < time() - 900; })),
	];
	$size = 0; $free = 0; $tables = 0;
	foreach ((array) $wpdb->get_results($wpdb->prepare('SHOW TABLE STATUS LIKE %s', $wpdb->esc_like($wpdb->base_prefix) . '%')) as $t) {
		$tables++; $size += $t->Data_length + $t->Index_length; $free += $t->Data_free;
	}
	$out['tables'] = $tables; $out['size'] = (int) $size; $out['free'] = (int) $free;
	foreach (['WP_DEBUG', 'DISALLOW_FILE_EDIT', 'DISALLOW_FILE_MODS', 'DISABLE_WP_CRON', 'AUTOMATIC_UPDATER_DISABLED'] as $k) {
		$out['const'][$k] = defined($k) && constant($k);
	}
	$core = defined('WP_AUTO_UPDATE_CORE') ? WP_AUTO_UPDATE_CORE : 'minor';
	$out['core_auto'] = $core === false || $core === 'false' || $out['const']['AUTOMATIC_UPDATER_DISABLED'] ? 'false' : ($core === true || $core === 'true' ? 'true' : 'minor');
	$json = wp_json_encode($out, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE);
	if ($json === false || file_put_contents(__DIR__ . '/out.json', $json) === false) { $hp_fail('lista nu a putut fi scrisă'); }
	break;

case 'options':
	foreach ($hp_in['options'] as $k => $v) {
		if ($k === 'permalink_structure') {
			$wp_rewrite->set_permalink_structure($v);
			continue;
		}
		if ($k === 'timezone_string' && preg_match('/^[+-]\d/', $v)) { continue; } // an offset, kept as it is
		update_option($k, in_array($k, ['blogname', 'blogdescription'], true) ? esc_html($v) : $v);
	}
	flush_rewrite_rules(false);
	WP_CLI::success('Setări salvate.');
	break;

case 'user-add':
	$id = wp_insert_user(wp_slash(['user_login' => $hp_in['login'], 'user_email' => $hp_in['email'], 'user_pass' => $hp_in['pass'],
		'role' => $hp_in['role'], 'display_name' => $hp_in['name'] ?: $hp_in['login']]));
	is_wp_error($id) ? $hp_fail($id) : WP_CLI::success('Utilizator creat.');
	break;

case 'user-save':
	$u = get_userdata((int) $hp_in['id']);
	if (!$u) { $hp_fail('utilizatorul nu mai există'); }
	if (in_array('administrator', $u->roles, true) && $hp_in['role'] !== 'administrator' && !$hp_admins($u->ID)) {
		$hp_fail('e singurul administrator: fă întâi alt administrator');
	}
	add_filter('send_password_change_email', '__return_false');
	$d = ['ID' => $u->ID, 'user_email' => $hp_in['email'], 'display_name' => $hp_in['name'] ?: $u->user_login];
	if (($hp_in['pass'] ?? '') !== '') { $d['user_pass'] = $hp_in['pass']; }
	$owner = email_exists($hp_in['email']);
	if ($owner && $owner !== $u->ID) { $hp_fail('adresa de e-mail e a altui utilizator'); }
	$id = wp_update_user(wp_slash($d));
	if (is_wp_error($id)) { $hp_fail($id); }
	// Other roles, given by a plugin, stay when the first one is the same.
	if ((array_values($u->roles)[0] ?? '') !== $hp_in['role']) { $u->set_role($hp_in['role']); }
	if (isset($d['user_pass'])) { WP_Session_Tokens::get_instance($u->ID)->destroy_all(); }
	WP_CLI::success('Utilizator salvat.');
	break;

case 'user-delete':
	$u = get_userdata((int) $hp_in['id']);
	if (!$u) { $hp_fail('utilizatorul nu mai există'); }
	if (!$hp_admins($u->ID)) { $hp_fail('trebuie să rămână cel puțin un administrator'); }
	$to = (int) ($hp_in['to'] ?? 0);
	if ($to && ($to === $u->ID || !get_userdata($to))) { $hp_fail('alege alt utilizator care preia conținutul'); }
	wp_delete_user($u->ID, $to ?: null) ? WP_CLI::success('Utilizator șters.') : $hp_fail('utilizatorul nu a putut fi șters');
	break;

case 'clean':
	$what = (array) $hp_in['what'];
	$drop = function ($sql) use ($wpdb) {
		$n = 0;
		foreach ($wpdb->get_col($sql) as $id) { if (wp_delete_post((int) $id, true)) { $n++; } }
		return $n;
	};
	if (in_array('revisions', $what, true)) { WP_CLI::log('Revizii șterse: ' . $drop("SELECT ID FROM $wpdb->posts WHERE post_type='revision'")); }
	if (in_array('trash', $what, true)) { WP_CLI::log('Articole din coș și ciorne automate șterse: ' . $drop("SELECT ID FROM $wpdb->posts WHERE post_status IN ('trash','auto-draft')")); }
	if (in_array('spam', $what, true)) {
		$n = 0;
		foreach ($wpdb->get_col("SELECT comment_ID FROM $wpdb->comments WHERE comment_approved IN ('spam','trash')") as $id) { if (wp_delete_comment((int) $id, true)) { $n++; } }
		WP_CLI::log('Comentarii spam și din coș șterse: ' . $n);
	}
	if (in_array('transients', $what, true)) { delete_expired_transients(true); WP_CLI::log('Date temporare expirate: șterse'); }
	if (in_array('optimize', $what, true)) {
		$n = 0;
		foreach ((array) $wpdb->get_col($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($wpdb->base_prefix) . '%')) as $t) {
			$wpdb->query('OPTIMIZE TABLE `' . str_replace('`', '``', $t) . '`');
			$n++;
		}
		WP_CLI::log('Tabele optimizate: ' . $n);
	}
	WP_CLI::success('Curățenie terminată.');
	break;

default:
	$hp_fail('operație necunoscută');
}
