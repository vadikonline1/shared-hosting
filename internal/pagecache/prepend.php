<?php
// hpanel: decides which pages OpenLiteSpeed may keep, and empties the cache
// when the site changes. Written by the panel: changes are lost.
//
// The web server's rules set HP_CACHE=1 only for requests that look the same
// for every visitor (GET, no session or login cookie). A page is kept only if
// the answer also says nothing personal; in doubt it is not kept.
if (PHP_SAPI === 'litespeed' && !class_exists('HPanelCache', false)) {
    final class HPanelCache
    {
        const TTL = 0/*TTL*/;
        const MAX = 2097152;
        private static $whole = true;
        private static $done = false;
        private static $purged = false;

        public static function start()
        {
            $get = isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : '';
            if (isset($_SERVER['HP_CACHE']) && $_SERVER['HP_CACHE'] === '1' && $get === 'GET' && empty($_SERVER['QUERY_STRING'])) {
                register_shutdown_function(array(__CLASS__, 'done'));
                ob_start(array(__CLASS__, 'output'), self::MAX);
                return;
            }
            if (isset($_SERVER['HTTP_X_HPANEL_CHECK'])) {
                header('X-HPanel-Cache: rule');
            }
            // Something signed in changes the site: without WordPress there is
            // no better sign than a form sent with a session.
            if ($get !== 'GET' && $get !== 'HEAD' && $get !== 'OPTIONS' && !empty($_COOKIE)) {
                header('X-LiteSpeed-Purge: *');
            }
            self::wordpress();
        }

        public static function done()
        {
            self::$done = true;
        }

        // output gets the whole page, or its first part when it is too long
        // or the application sends it piece by piece: what comes later could
        // still fail, and half a page must not be kept.
        public static function output($buf, $phase)
        {
            if ($phase & PHP_OUTPUT_HANDLER_CLEAN) {
                return $buf;
            }
            if (headers_sent()) {
                return $buf;
            }
            if (!self::$done || !($phase & PHP_OUTPUT_HANDLER_FINAL)) {
                self::$whole = false;
            }
            $why = self::refuse($buf);
            if ($why === '') {
                header('X-LiteSpeed-Cache-Control: public,max-age=' . self::TTL);
            }
            if (isset($_SERVER['HTTP_X_HPANEL_CHECK'])) {
                header('X-HPanel-Cache: ' . ($why === '' ? 'ok' : $why));
            }
            return $buf;
        }

        private static function refuse($buf)
        {
            if (!self::$whole) {
                return 'stream';
            }
            if (strlen($buf) === 0) {
                return 'empty';
            }
            if (http_response_code() !== 200) {
                return 'status';
            }
            $e = error_get_last();
            if ($e && ($e['type'] & (E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR | E_USER_ERROR | E_RECOVERABLE_ERROR))) {
                return 'error';
            }
            if (connection_status() !== 0) {
                return 'stream';
            }
            if (defined('DONOTCACHEPAGE') && DONOTCACHEPAGE) {
                return 'app';
            }
            if (function_exists('session_status') && session_status() === PHP_SESSION_ACTIVE) {
                return 'session';
            }
            foreach (array('REST_REQUEST', 'DOING_AJAX', 'DOING_CRON', 'XMLRPC_REQUEST', 'WP_ADMIN') as $c) {
                if (defined($c) && constant($c)) {
                    return 'app';
                }
            }
            if (function_exists('is_user_logged_in') && did_action('init') && is_user_logged_in()) {
                return 'session';
            }
            if (ini_get('zlib.output_compression')) {
                return 'encoding';
            }
            foreach (headers_list() as $h) {
                $p = explode(':', $h, 2);
                $v = strtolower(trim(isset($p[1]) ? $p[1] : ''));
                switch (strtolower(trim($p[0]))) {
                    case 'set-cookie':
                        return 'cookie';
                    case 'x-litespeed-cache-control':
                        return 'app'; // the application decided
                    case 'cache-control':
                        if (preg_match('/no-store|no-cache|private|max-age=0\b/', $v)) {
                            return 'header';
                        }
                        break;
                    case 'pragma':
                        if (strpos($v, 'no-cache') !== false) {
                            return 'header';
                        }
                        break;
                    case 'expires':
                        $t = strtotime($v);
                        if ($t === false || $t <= time()) {
                            return 'header';
                        }
                        break;
                    case 'vary':
                        if (trim(str_replace('accept-encoding', '', $v), ' ,') !== '') {
                            return 'vary';
                        }
                        break;
                    case 'content-type':
                        if (!preg_match('#^(text/html|text/xml|application/(xhtml|rss|atom)\+xml|application/xml)\b#', $v)) {
                            return 'type';
                        }
                        break;
                    case 'content-security-policy':
                        if (strpos($v, "'nonce-") !== false) {
                            return 'nonce';
                        }
                        break;
                    case 'content-encoding':
                    case 'content-disposition':
                    case 'x-accel-buffering':
                        return 'encoding';
                }
            }
            return '';
        }

        // purge empties the site's page cache, once per request.
        public static function purge()
        {
            if (self::$purged) {
                return;
            }
            self::$purged = true;
            if (!headers_sent()) {
                header('X-LiteSpeed-Purge: *');
            } else {
                // Too late for the web server: the panel looks for this file.
                @touch(sys_get_temp_dir() . '/.hpanel-cache-purge');
            }
        }

        // wordpress asks to be told about changes. WordPress takes over what
        // is in $wp_filter when it starts; nothing else reads it.
        private static function wordpress()
        {
            $on = array(
                'muplugins_loaded' => array('started', 0),
                'transition_post_status' => array('post', 3),
                'clean_post_cache' => array('postChanged', 2),
                'deleted_post' => array('postChanged', 2),
                'updated_option' => array('option', 1),
            );
            foreach (array('wp_update_comment_count', 'edit_comment', 'created_term', 'edited_term', 'delete_term', 'switch_theme',
                'customize_save_after', 'wp_update_nav_menu', 'activated_plugin', 'deactivated_plugin', 'upgrader_process_complete',
                'woocommerce_updated_product_stock', 'woocommerce_product_set_stock_status', 'permalink_structure_changed') as $h) {
                $on[$h] = array('purge', 0);
            }
            if (!isset($GLOBALS['wp_filter'])) {
                $GLOBALS['wp_filter'] = array();
            }
            foreach ($on as $h => $f) {
                $GLOBALS['wp_filter'][$h][10]['hpanel_' . $h] = array('function' => array(__CLASS__, $f[0]), 'accepted_args' => $f[1]);
            }
        }

        public static function started()
        {
            if (!headers_sent() && !self::$purged) {
                header_remove('X-LiteSpeed-Purge'); // WordPress tells exactly
            }
        }

        public static function post($new, $old, $post = null)
        {
            if (($new === 'publish' || $old === 'publish') && !self::hidden($post)) {
                self::purge();
            }
        }

        public static function postChanged($id, $post = null)
        {
            if (is_object($post) && isset($post->post_status) && ($post->post_status === 'publish' || $post->post_status === 'inherit' && $post->post_type === 'attachment') && !self::hidden($post)) {
                self::purge();
            }
        }

        private static function hidden($post)
        {
            return is_object($post) && in_array($post->post_type, array('revision', 'customize_changeset', 'scheduled-action', 'oembed_cache', 'user_request'), true);
        }

        // option: settings saved by someone signed in, in the administration.
        public static function option($name)
        {
            if (self::$purged || !is_string($name) || preg_match('/^(_transient|_site_transient|cron$|recently_|user_count|auto_updater|action_scheduler|.*(_lock|_nonce|_cache|_last_|_timestamp))/', $name)) {
                return;
            }
            if ((defined('WP_ADMIN') || defined('REST_REQUEST')) && isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] !== 'GET'
                && function_exists('current_user_can') && did_action('init') && current_user_can('edit_posts')
                && !(isset($_POST['action']) && $_POST['action'] === 'heartbeat')) {
                self::purge();
            }
        }
    }
    HPanelCache::start();
}
