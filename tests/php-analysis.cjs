const test = require('node:test');
const assert = require('node:assert/strict');
const { createScanner } = require('./helpers/scanner.cjs');
const { phpAnalysis } = require('../out/phpAnalysis');
const { languageForPath, workspaceScanGlobs } = require('../out/languageSupport');
const scanner = createScanner();
const scan = (text, file = '/project/app.php') => scanner.scan(text, 'php', file);
const has = (text, id, file) => scan(text, file).some(f => f.rule.id === id);

test('PHP discovers include files and templates', () => {
  for (const file of ['page.phtml', 'library.inc', 'view.blade.php']) assert.equal(languageForPath(file), 'php');
  assert.match(workspaceScanGlobs({get: (_, fallback) => fallback}).join(), /phtml,inc/);
});
test('PHP AST handles multiline output and preserves location', () => {
  const text = '<?php\n$id = $_GET["id"];\necho\n  $id;';
  const finding = scan(text).find(f => f.rule.id === 'PHP-ECHO-XSS');
  assert.ok(finding); assert.equal(finding.line, 2); assert.equal(finding.endLine, 3);
  assert.equal(finding.evidence.confidence, 'medium');
});
test('PHP comments, literal code, and inline HTML do not execute', () => {
  const text = '<p>echo $_GET["x"];</p><?php\n/* echo $_GET["x"]; */\n$x = \'echo $_GET["x"];\';';
  assert.ok(phpAnalysis(text, 'app.php'));
  assert.equal(has(text, 'PHP-ECHO-XSS'), false);
});
test('PHP follows input aliases into multiline queries', () => {
  const text = '<?php\n$id=$_GET["id"];\n$alias=$id;\n$sql="SELECT * FROM users WHERE id=" . $alias;\n$pdo->query(\n$sql\n);';
  assert.ok(has(text, 'PHP-SQL-INJECTION'));
});
test('PHP handles escaping, numeric conversion, and reassignment', () => {
  for (const expr of ['htmlspecialchars($id, ENT_QUOTES, "UTF-8")', 'intval($id)', '(int)$id']) {
    assert.equal(has(`<?php $id=$_GET['id']; echo ${expr};`, 'PHP-ECHO-XSS'), false, expr);
  }
  assert.equal(has('<?php $id=$_GET["id"]; $id="constant"; echo $id;', 'PHP-ECHO-XSS'), false);
  assert.equal(has('<?php $pdo->prepare("SELECT * FROM users WHERE id = ?")->execute([$_GET["id"]]);', 'PHP-SQL-INJECTION'), false);
  assert.ok(has('<?php $id=htmlspecialchars($_GET["id"]); $pdo->query("SELECT ".$id);', 'PHP-SQL-INJECTION'));
});
test('PHP reports command and file sinks through variables', () => {
  assert.ok(has('<?php $x=$_POST["command"]; system($x);', 'PHP-TAINT-COMMAND'));
  assert.ok(has('<?php $x=$_GET["path"]; file_get_contents($x);', 'PHP-TAINT-FILE'));
});
test('Laravel and Symfony request APIs flow into output', () => {
  for (const expr of ['request("name")', '$request->input("name")', '$request->query->get("name")']) {
    assert.ok(has(`<?php $name=${expr}; echo $name;`, 'PHP-ECHO-XSS'), expr);
  }
});
test('WordPress escaping is recognized', () => {
  assert.equal(has('<?php $x=$_GET["x"]; echo esc_html($x);', 'PHP-ECHO-XSS'), false);
  assert.ok(has('<?php $wpdb->prepare("SELECT * FROM t WHERE id=$id");', 'WORDPRESS-PREPARE-INTERPOLATION'));
});
test('Blade raw output, escaped output, comments, and framework switch', () => {
  const file = '/project/view.blade.php';
  assert.ok(has('<div>{!!\n $content\n !!}</div>', 'LARAVEL-BLADE-RAW', file));
  assert.equal(has('<div>{{ $content }}</div>', 'LARAVEL-BLADE-RAW', file), false);
  assert.equal(has('{{-- {!! $content !!} --}}', 'LARAVEL-BLADE-RAW', file), false);
  assert.equal(createScanner({'frameworks.laravel':false}).scan('{!! $content !!}', 'php', file).some(f => f.rule.id === 'LARAVEL-BLADE-RAW'), false);
});
test('PHP framework CSRF checks detect explicit disabling', () => {
  assert.ok(has('<?php Route::post("/save", $handler)->withoutMiddleware([VerifyCsrfToken::class]);', 'LARAVEL-CSRF-DISABLED'));
  assert.ok(has("<?php $options=['csrf_protection' => false];", 'SYMFONY-CSRF-DISABLED'));
});
test('Incomplete PHP falls back to patterns without throwing', () => {
  assert.equal(phpAnalysis('<?php echo $_GET["x"]; function {', 'app.php'), undefined);
  assert.ok(has('<?php echo $_GET["x"]; function {', 'PHP-ECHO-XSS'));
});
test('Conditional paths retain unsafe input and variable names are case sensitive', () => {
  assert.ok(has('<?php $id=$_GET["id"]; if ($ok) { $id="safe"; } echo $id;', 'PHP-ECHO-XSS'));
  assert.ok(has('<?php if ($ok) { $id=$_GET["id"]; } else { $id="safe"; } echo $id;', 'PHP-ECHO-XSS'));
  assert.ok(has('<?php $id=$_GET["id"]; $ID="safe"; echo $id;', 'PHP-ECHO-XSS'));
  assert.equal(has('<?php $id=$_GET["id"]; function other() { echo $id; }', 'PHP-ECHO-XSS'), false);
});
test('Numeric validation and constant WordPress prepared queries remain SQL safe', () => {
  assert.equal(has('<?php $id=(int)$_GET["id"]; $pdo->query("SELECT ".$id);', 'PHP-SQL-INJECTION'), false);
  assert.equal(has('<?php $id=filter_input(INPUT_GET,"id",FILTER_VALIDATE_INT); echo $id;', 'PHP-ECHO-XSS'), false);
  assert.equal(has('<?php $sql=$wpdb->prepare("SELECT * FROM t WHERE id=%d", $_GET["id"]); $wpdb->query($sql);', 'PHP-SQL-INJECTION'), false);
  assert.ok(has('<?php $pdo->query(getQuery());', 'PHP-SQL-VARIABLE'));
  assert.equal(has('<?php exec($_GET["cmd"]);', 'PHP-SQL-INJECTION'), false);
});
test('Blade PHP blocks and complete escaping expressions are checked', () => {
  const file = '/project/view.blade.php';
  assert.ok(has('@php\n$x=$_GET["x"]; echo $x;\n@endphp', 'PHP-ECHO-XSS', file));
  assert.equal(has('{!! e($content) !!}', 'LARAVEL-BLADE-RAW', file), false);
  assert.ok(has('{!! e($safe) . $unsafe !!}', 'LARAVEL-BLADE-RAW', file));
});
test('PHP suffixes work in plain text editor documents and respect language switches', () => {
  assert.ok(scanner.scan('<?php echo $_GET["x"];', 'plaintext', '/project/lib.inc').some(f => f.rule.id === 'PHP-ECHO-XSS'));
  assert.equal(createScanner({'languages.php':false}).scan('<?php echo $_GET["x"];', 'plaintext', '/project/lib.inc').length, 0);
});
test('PHP supports print, interpolated queries, PostgreSQL and Doctrine execution', () => {
  assert.ok(has('<?php $x=$_GET["x"]; print $x;', 'PHP-ECHO-XSS'));
  for (const sink of ['$pdo->query($sql)', 'pg_query($db,$sql)', 'mysqli_query($db,$sql)', '$connection->executeQuery($sql)']) {
    assert.ok(has(`<?php $id=$_GET['id']; $sql="SELECT * FROM t WHERE id=$id"; ${sink};`, 'PHP-SQL-INJECTION'), sink);
  }
  const findings = scan('<?php unserialize($_GET["data"]);').filter(f => f.rule.id === 'A08-DESERIALIZE-PHP');
  assert.equal(findings.length, 1);
});
test('WordPress detects multiline prepare interpolation and custom methods are not sanitizers', () => {
  assert.ok(has('<?php $wpdb->prepare(\n"SELECT " . $_GET["x"]\n);', 'WORDPRESS-PREPARE-INTERPOLATION'));
  assert.ok(has('<?php $x=$_GET["x"]; echo $custom->htmlspecialchars($x);', 'PHP-ECHO-XSS'));
});
test('PHP byte and character bounds retain a fallback for large files', () => {
  assert.equal(phpAnalysis(' '.repeat(1024 * 1024 + 1), 'large.php'), undefined);
  assert.equal(phpAnalysis('// ' + 'é'.repeat(600000), 'large.php'), undefined);
});
