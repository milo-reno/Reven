<?php
$password = "S3cr3t_Real_Pass";
function check($label, $pass) {
    $g = $GLOBALS['password'];
    try { $r1 = @strcmp($pass, $g); } catch (\Throwable $e) { $r1 = 'TypeError'; }
    $r2 = ($r1 == 0);      // 松散比较 ==
    $r3 = !empty($pass);
    printf("[%-22s] strcmp=%-12s ==0:%-5s !empty:%-5s => %s\n",
        $label,
        is_string($r1) ? $r1 : var_export($r1, true),
        $r2 ? 'TRUE' : 'false',
        $r3 ? 'TRUE' : 'false',
        ($r2 && $r3) ? '*** 进 flag 分支 ***' : 'denied');
}
printf("PHP version: %s\n\n", PHP_VERSION);
check('wrong string',      'wrong');
check('correct password',  'S3cr3t_Real_Pass');
check('array []=x',        array('x'));
check('empty array []',    array());
check('null',              null);
check('string "0"',        '0');
check('empty string',      '');
check('bool true',         true);
echo "\n--- 补充: 松散比较真值表要点 ---\n";
var_dump(null == 0, null == '', null == false, array() == null, array() == false);
