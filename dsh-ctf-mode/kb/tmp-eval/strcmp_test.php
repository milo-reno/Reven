<?php
$password = "S3cr3t_Real_Pass";
function check($label,$pass){
    $r1 = @strcmp($pass,$GLOBALS['password']);
    $r2 = ($r1 == 0);
    $r3 = !empty($pass);
    $ok = ($r2 && $r3);
    printf("[%-22s] strcmp=%s  strcmp==0:%s  !empty:%s  => %s\n",
        $label, var_export($r1,true), $r2?'true':'false', $r3?'true':'false',
        $ok ? '*** FLAG PATH OPEN ***' : 'denied');
}
echo "PHP version: ".PHP_VERSION."\n";
check("正常字符串(错密码)", "wrong");
check("正确密码",           "S3cr3t_Real_Pass");
check("数组 []=x",          array("x"));
check("空数组 []",          array());
check("null",               null);
check("0",                  "0");
check("空串",               "");
