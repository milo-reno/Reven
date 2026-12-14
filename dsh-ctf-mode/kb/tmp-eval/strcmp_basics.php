<?php
// strcmp($a, $b) 三个可能的结果
printf("PHP %s\n\n", PHP_VERSION);

$cases = [
    ['"abc" vs "abc"', 'abc', 'abc'],
    ['"abc" vs "abd"', 'abc', 'abd'],
    ['"abd" vs "abc"', 'abd', 'abc'],
    ['"abc" vs "ab" ', 'abc', 'ab'],
    ['"ab"  vs "abc"', 'ab',  'abc'],
    ['"abc" vs "ABC"', 'abc', 'ABC'],
    ['"B"   vs "a"  ', 'B',   'a'],
    ['"0"   vs "0e1"', '0',   '0e1'],
];
foreach ($cases as [$label, $a, $b]) {
    $r = strcmp($a, $b);
    printf("strcmp(%-9s, %-9s) = %4d   %s   (=0? %s)\n",
        var_export($a, true), var_export($b, true), $r,
        $r === 0 ? '相等' : ($r < 0 ? '前者小' : '前者大'),
        $r == 0 ? 'YES' : 'no');
}

echo "\n--- 关键: 返回值的\"正负\"是逐字节 ASCII 差 ---\n";
// 'abc' vs 'abd' : 前两字节相同, 第3字节 'c'(99) vs 'd'(100) -> 99-100 = -1
printf("'c'=%d, 'd'=%d  ->  差 = %d\n", ord('c'), ord('d'), ord('c') - ord('d'));
// 'B' vs 'a' : 首字节 'B'(66) vs 'a'(97) -> 66-97 = -31
printf("'B'=%d, 'a'=%d  ->  差 = %d\n", ord('B'), ord('a'), ord('B') - ord('a'));

echo "\n--- 判据为什么写成 == 0 ---\n";
$real = 'S3cr3t';
foreach (['S3cr3t', 'wrong', '', 'S3cr3t '] as $in) {
    $r = strcmp($in, $real);
    printf("  输入 %-10s => strcmp=%-4d  if(strcmp(...)==0):%s\n",
        var_export($in, true), $r, ($r == 0) ? '真 -> 放行' : '假 -> 拒绝');
}

echo "\n--- 附: 跟 == 直接比字符串的区别 ---\n";
var_dump('0e1' == '0e2');        // true: 两个都当数字 0
var_dump(strcmp('0e1', '0e2'));  // -1 : 逐字节比字符串
echo "=> strcmp 只看字符本身; == 会做类型转换(这就是弱类型题的根)\n";
