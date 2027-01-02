<?php
// Copies the rows of a Laravel project's SQLite database into the MariaDB
// database that the project now uses. Started by the panel in the project's
// directory, as the site's user:
//   php sqlite2mysql.php check <file>   the file is a database of this project
//   php sqlite2mysql.php copy <file>    both databases have the same migrations
set_exception_handler(function (Throwable $e) { stop($e->getMessage()); });

function stop(string $m): never
{
    echo "\n", str_replace("\n", ' ', $m), "\n";
    exit(1);
}

[, $what, $file] = $argv;
$opt = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC];
$src = new PDO('sqlite:'.$file, null, null, $opt);
$id = fn (string $n): string => '"'.str_replace('"', '""', $n).'"';
$tables = $src->query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name")->fetchAll(PDO::FETCH_COLUMN);

require 'vendor/autoload.php';
$a = require 'bootstrap/app.php';
(new Illuminate\Foundation\Bootstrap\LoadEnvironmentVariables)->bootstrap($a);
(new Illuminate\Foundation\Bootstrap\LoadConfiguration)->bootstrap($a);
$c = $a['config'];
$m = $c['database.migrations'];
$migrations = is_array($m) ? ($m['table'] ?? 'migrations') : ($m ?: 'migrations');

if ($what === 'check') {
    if (($r = $src->query('PRAGMA quick_check')->fetchColumn()) !== 'ok') {
        stop("fișierul SQLite e deteriorat: $r");
    }
    if (! in_array($migrations, $tables, true)) {
        stop("fișierul nu e o bază a acestei aplicații (nu are tabelul $migrations): poate e al unei versiuni vechi, pe care doar aplicația o poate importa");
    }
    exit;
}

$x = $c['database.connections.'.$c['database.default']] ?? [];
if (! in_array($x['driver'] ?? '', ['mysql', 'mariadb'], true)) {
    stop('aplicația nu folosește baza MariaDB nouă: config/database.php nu ține cont de .env');
}
$dsn = ! empty($x['unix_socket']) ? "unix_socket={$x['unix_socket']}" : "host={$x['host']};port=".($x['port'] ?? 3306);
$dst = new PDO("mysql:$dsn;dbname={$x['database']};charset=".($x['charset'] ?? 'utf8mb4'), $x['username'], $x['password'],
    $opt + [PDO::ATTR_EMULATE_PREPARES => false]);
$dst->exec("SET FOREIGN_KEY_CHECKS=0, sql_mode='STRICT_ALL_TABLES,NO_AUTO_VALUE_ON_ZERO,NO_ENGINE_SUBSTITUTION'");
$q = fn (string $n): string => '`'.str_replace('`', '``', $n).'`';
$zone = new DateTimeZone($c['app.timezone'] ?: 'UTC');

$has = [];
foreach ($dst->query('SELECT table_name t, column_name c, data_type d, is_nullable n, extra e FROM information_schema.columns WHERE table_schema=DATABASE()') as $r) {
    $has[$r['t']][strtolower($r['c'])] = $r;
}
$text = ['char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext', 'binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob', 'enum', 'set'];
$done = $rows = 0;
$dst->beginTransaction();
foreach ($tables as $t) {
    if ($t === $migrations) {
        continue;
    }
    $n = (int) $src->query('SELECT COUNT(*) FROM '.$id($t))->fetchColumn();
    if (! isset($has[$t])) {
        if ($n > 0) {
            stop("tabelul $t are $n rânduri, dar versiunea de acum a aplicației nu îl are în MariaDB");
        }
        continue;
    }
    $dst->exec('DELETE FROM '.$q($t)); // what the migrations put there is in the old data too
    $done++;
    if ($n === 0) {
        continue;
    }
    $cols = [];
    foreach ($src->query('PRAGMA table_info('.$id($t).')') as $r) {
        $to = $has[$t][strtolower($r['name'])] ?? null;
        if (! $to) {
            stop("coloana $t.{$r['name']} nu există în MariaDB");
        }
        if (! preg_match('/\b(VIRTUAL|STORED|PERSISTENT) GENERATED\b/i', $to['e'])) {
            $cols[$r['name']] = $to;
        }
    }
    $put = $dst->prepare('INSERT INTO '.$q($t).' ('.implode(',', array_map(fn ($r) => $q($r['c']), $cols)).') VALUES ('.implode(',', array_fill(0, count($cols), '?')).')');
    $k = 0;
    foreach ($src->query('SELECT '.implode(',', array_map($id, array_keys($cols))).' FROM '.$id($t)) as $row) {
        $v = [];
        foreach ($cols as $name => $to) {
            $y = $row[$name];
            if ($y === '' && $to['n'] === 'YES' && ! in_array($to['d'], $text, true)) {
                $y = null; // SQLite lets any column be empty text
            } elseif (is_string($y) && in_array($to['d'], ['datetime', 'timestamp'], true) && preg_match('/^\d{4}-\d\d-\d\d[T ][\d:.]+(Z|[+-]\d\d:?\d\d)$/', $y)) {
                $y = (new DateTimeImmutable($y))->setTimezone($zone)->format('Y-m-d H:i:s.u');
            }
            $v[] = $y;
        }
        try {
            $put->execute($v);
        } catch (PDOException $e) {
            stop("tabelul $t, rândul ".($k + 1).': '.$e->getMessage());
        }
        $k++;
    }
    $now = (int) $dst->query('SELECT COUNT(*) FROM '.$q($t))->fetchColumn();
    if ($now !== $n || $k !== $n) {
        stop("tabelul $t: $n rânduri în SQLite, dar $now în MariaDB");
    }
    echo "$t: $n\n";
    $rows += $n;
}
$dst->commit();
echo "\nhpanel-import:", json_encode(['tables' => $done, 'rows' => $rows]), "\n";
