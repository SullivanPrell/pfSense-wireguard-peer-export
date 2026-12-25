<?php
/*
 * exec.php — run one source file against the stub pfSense and report what it did.
 *
 * Reads {file, cfg, post, get, files, eval, tz} as JSON on stdin and writes
 * {output, cfg, writes, calls, cron, mail, wg, error, audit} to result.json. One
 * process per case, because the request handlers end in exit().
 *
 * The file is copied to a scratch directory with its absolute paths redirected
 * there, so nothing outside it is touched, and `wg` is a fake that logs its
 * arguments.
 */

$in  = json_decode(stream_get_contents(STDIN), true);
date_default_timezone_set($in['tz'] ?? 'UTC');
$src = dirname(__DIR__, 2) . '/src';
$tmp = getenv('WGX_TEST_DIR');
$stubs = dirname(__DIR__) . '/render-check/stubs';
set_include_path($stubs);
ini_set('display_errors', 'stderr');
error_reporting(E_ALL & ~E_WARNING & ~E_NOTICE & ~E_DEPRECATED);

file_put_contents("$tmp/wg", <<<SH
#!/bin/sh
case "\$1" in
  genkey|genpsk) head -c 32 /dev/urandom | base64 ;;
  pubkey) base64 -d | openssl dgst -sha256 -binary | base64 ;;
  *) echo "\$*" >> "$tmp/wg.log" ;;
esac
SH);
chmod("$tmp/wg", 0755);

function redirect(string $file): string {
    global $src, $tmp;
    $out = $tmp . '/' . basename($file);
    file_put_contents($out, strtr(file_get_contents("$src/$file"), [
        '/usr/local/bin/wg' => "$tmp/wg", '/usr/bin/wg' => "$tmp/wg",
        '/var/db/' => "$tmp/", "'/var/db'" => "'$tmp'", '/tmp/' => "$tmp/",
        "'/usr/local/pkg/wgexport.inc'" => "'$tmp/wgexport.inc'",
        "'/usr/local/www/wgx'" => "'$tmp'",
        'class_exists("ZipArchive")' => 'false', // pfSense's PHP has no zip extension
    ]));
    return $out;
}

require_once 'guiconfig.inc';
$GLOBALS['__cfg'] = $in['cfg'];
$_SERVER += ['REMOTE_ADDR' => '192.168.1.100', 'HTTP_HOST' => 'fw.example.test'];
$_SERVER['REQUEST_METHOD'] = empty($in['post']) ? 'GET' : 'POST';
$_POST = $in['post'] ?? [];
$_GET = $in['get'] ?? [];
$_FILES = $in['files'] ?? [];
$_SESSION = ['Username' => 'admin'];

$error = null;
register_shutdown_function(function () use (&$error) {
    global $tmp;
    $out = '';
    while (ob_get_level()) { $out = ob_get_clean() . $out; }
    $fatal = error_get_last();
    if ($error === null && $fatal && ($fatal['type'] & (E_ERROR | E_PARSE | E_COMPILE_ERROR))) {
        $error = $fatal['message'];
    }
    file_put_contents("$tmp/result.json", json_encode([
        'output' => $out, 'cfg' => $GLOBALS['__cfg'], 'error' => $error,
        'audit' => (string) @file_get_contents("$tmp/wgx_audit.log"),
        'writes' => $GLOBALS['__writes'] ?? [], 'calls' => $GLOBALS['__calls'] ?? [],
        'cron' => $GLOBALS['__cron'] ?? [], 'mail' => $GLOBALS['__mail'] ?? [],
        'wg' => is_file("$tmp/wg.log") ? file("$tmp/wg.log", FILE_IGNORE_NEW_LINES) : [],
    ], JSON_PARTIAL_OUTPUT_ON_ERROR));
});

ob_start();
try {
    $main = redirect($in['file']);
    if ($in['file'] !== 'usr/local/pkg/wgexport.inc') { redirect('usr/local/pkg/wgexport.inc'); }
    require $main;
    if (isset($in['eval'])) {
        while (ob_get_level()) { ob_end_clean(); }
        ob_start();
        echo json_encode(eval($in['eval']));
    }
} catch (\Throwable $e) {
    $error = get_class($e) . ': ' . $e->getMessage() . ' at line ' . $e->getLine();
}
