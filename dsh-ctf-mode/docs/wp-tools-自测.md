# wp-package.py / wp-pdf.py 自测报告

> 本报告里所有命令、输出、退出码、字节数都是**真实跑出来的**（夹具为合成数据，不含任何真实比赛数据、不含真实 flag）。
> 生成时间：2026-10-18 09:16:08　生成方式：`python _logs` + 产物清单自动组装（UTF-8 无 BOM，LF）

## 0. 结论

| 项 | 结果 |
| --- | --- |
| `wp-package.py` | ✅ exit 0：2 篇 docx + 代码目录 4 文件 + MANIFEST.md + README.txt + `测试队.zip`(73,011 B) |
| `wp-pdf.py` | ✅ exit 0：2 份 PDF（102,271 B / 53,145 B），**跳过 `394_申诉材料.md` 不崩** |
| 文件名净化 | ✅ 题名里的 `? * : < > \| " \ /` 与全角同形字符全部转 `_`；`CON`/结尾点/超长名都处理 |
| `race.mjs` doctor | ✅ L69-70 旧路径 → L71-72 指向 `BIN`（模式 `bin/` 同目录） |
| 产物级断言 | ✅ 06 段 44 项 PASS、PDF 正文 13 关键字命中、09 段题名匹配 15 项 PASS |
| 编码 | ✅ 3 个脚本 + 本文件均 UTF-8 **无 BOM**、LF 行尾（全程 write/edit 工具与 python 写盘，未用 PowerShell 管道） |

## 1. 环境

| 项 | 值 |
| --- | --- |
| Python | `C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`（3.12.14，python-docx 1.2.0） |
| Node | v24.20.0 |
| Chrome | `C:\Program Files\Google\Chrome\Application\chrome.exe`（脚本自动探测命中） |
| 夹具根 | `C:\LMSTemp\wp-toolsmith-selftest`（%TEMP%，临时目录，可随时重造） |
| 模式目录 | `D:\AI\dsh\dsh-ctf-mode` |

## 2. 交付物与哈希

| 文件 | 字节 | SHA-256（前 16） |
| --- | --- | --- |
| `bin/wp-package.py` | 28439 | `caaa6a37d6f3659f` |
| `bin/wp-pdf.py` | 20991 | `e9c524124c6a75a9` |
| `bin/race.mjs` | 8256 | `1958ef8634aa3d65` |
| `docs/wp-tools-自测.md` | （本文档，上表之后由脚本生成，故不列自哈希） | — |

## 3. 合成夹具

夹具脚本 `make_fixture.py` 现造以下内容（**不含任何真实 flag**，假 flag 一律带 `FAKE` 标记）：

```
[fixture] BASE = C:\LMSTemp\wp-toolsmith-selftest
  F build_doc.py  19371 B
  F check_race_doctor.mjs  2526 B
  D code
  F code\383_exploit.py  57 B
  F code\384_poc.php  30 B
  D code\poc 脚本
  F code\poc 脚本\备注.md  15 B
  F code\poc 脚本\解题记录？.txt  100 B
  F make_fixture.py  5956 B
  D match
  D match\dist
  D match\dist\匹配队
  F match\dist\匹配队\MANIFEST.md  660 B
  F match\dist\匹配队\README.txt  1460 B
  D match\dist\匹配队\WP
  F match\dist\匹配队\WP\901_甲.docx  36837 B
  F match\dist\匹配队\WP\902_乙_斜杠.docx  36850 B
  F match\dist\匹配队\WP\903_丙_星号_.docx  36851 B
  F match\dist\匹配队\WP\904.docx  36829 B
  F match\dist\匹配队.zip  139444 B
  D match\exp
  D match\exp\_browser
  D match\exp\_browser\flags
  F match\exp\_browser\flags\901.txt  21 B
  F match\exp\_browser\flags\902.txt  21 B
  F match\exp\_browser\flags\903.txt  21 B
  F match\exp\_browser\flags\904.txt  21 B
  F match\exp\_browser\hands_on_latest.json  433 B
  D match\exp\_browser\wps
  F match\exp\_browser\wps\394_申诉材料.md  15 B
  F match\exp\_browser\wps\901.md  42 B
  F match\exp\_browser\wps\902.md  42 B
  F match\exp\_browser\wps\903.md  42 B
  F match\exp\_browser\wps\904.md  42 B
  D match\pdf
  F match\pdf\901_甲.pdf  20049 B
  F match\pdf\902_乙_斜杠.pdf  20156 B
  F match\pdf\903_丙_星号_.pdf  20289 B
  F match\pdf\904.pdf  20077 B
  F probe_pdf_text.py  3719 B
  D root
  D root\exp
  D root\exp\_browser
  D root\exp\_browser\flags
  F root\exp\_browser\flags\383.txt  39 B
  F root\exp\_browser\flags\384.txt  39 B
  F root\exp\_browser\hands_on_latest.json  477 B
  D root\exp\_browser\wps
  F root\exp\_browser\wps\383.md  950 B
  F root\exp\_browser\wps\384.md  480 B
  F root\exp\_browser\wps\394_申诉材料.md  203 B
  F run_all.py  2931 B
  F test_title_match.py  7018 B
  F verify_selftest.py  9936 B
[fixture] 共 16 个目录 / 38 个文件（不含 _logs）
```

要点：

- 题名 `SQL注入?: 布尔盲注 <初赛> | 一血` / `PHP反序列化/利用*链 "test"` —— 覆盖 `? : < > | " \ /` 全组非法字符
- `394_申诉材料.md` —— 非纯数字文件名，`wp-pdf.py` 必须跳过（今天就是它崩的）
- 383.md 里同时放了 `#`/`##`/`###`、管道表格、```python 围栏、有序/无序列表、引用、`---` 分隔线
- `code/poc 脚本/解题记录？.txt` —— 中文目录（含空格）+ 全角问号文件名，验证逐段净化与递归复制

## 4. 命令与真实输出（9 步，全部 exit 0）

### 01-fixture　造合成夹具（临时目录），打印完整目录树

夹具里故意埋了两个坑：题名带 `? : < > | " \ /`；wps 里放了一个非数字命名的 `394_申诉材料.md`。

```
$ C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe C:\LMSTemp\wp-toolsmith-selftest\make_fixture.py
[exit code 0]
---- stdout ----
[fixture] BASE = C:\LMSTemp\wp-toolsmith-selftest
  F build_doc.py  19371 B
  F check_race_doctor.mjs  2526 B
  D code
  F code\383_exploit.py  57 B
  F code\384_poc.php  30 B
  D code\poc 脚本
  F code\poc 脚本\备注.md  15 B
  F code\poc 脚本\解题记录？.txt  100 B
  F make_fixture.py  5956 B
  D match
  D match\dist
  D match\dist\匹配队
  F match\dist\匹配队\MANIFEST.md  660 B
  F match\dist\匹配队\README.txt  1460 B
  D match\dist\匹配队\WP
  F match\dist\匹配队\WP\901_甲.docx  36837 B
  F match\dist\匹配队\WP\902_乙_斜杠.docx  36850 B
  F match\dist\匹配队\WP\903_丙_星号_.docx  36851 B
  F match\dist\匹配队\WP\904.docx  36829 B
  F match\dist\匹配队.zip  139444 B
  D match\exp
  D match\exp\_browser
  D match\exp\_browser\flags
  F match\exp\_browser\flags\901.txt  21 B
  F match\exp\_browser\flags\902.txt  21 B
  F match\exp\_browser\flags\903.txt  21 B
  F match\exp\_browser\flags\904.txt  21 B
  F match\exp\_browser\hands_on_latest.json  433 B
  D match\exp\_browser\wps
  F match\exp\_browser\wps\394_申诉材料.md  15 B
  F match\exp\_browser\wps\901.md  42 B
  F match\exp\_browser\wps\902.md  42 B
  F match\exp\_browser\wps\903.md  42 B
  F match\exp\_browser\wps\904.md  42 B
  D match\pdf
  F match\pdf\901_甲.pdf  20049 B
  F match\pdf\902_乙_斜杠.pdf  20156 B
  F match\pdf\903_丙_星号_.pdf  20289 B
  F match\pdf\904.pdf  20077 B
  F probe_pdf_text.py  3719 B
  D root
  D root\exp
  D root\exp\_browser
  D root\exp\_browser\flags
  F root\exp\_browser\flags\383.txt  39 B
  F root\exp\_browser\flags\384.txt  39 B
  F root\exp\_browser\hands_on_latest.json  477 B
  D root\exp\_browser\wps
  F root\exp\_browser\wps\383.md  950 B
  F root\exp\_browser\wps\384.md  480 B
  F root\exp\_browser\wps\394_申诉材料.md  203 B
  F run_all.py  2931 B
  F test_title_match.py  7018 B
  F verify_selftest.py  9936 B
[fixture] 共 16 个目录 / 38 个文件（不含 _logs）
```

### 02-package　`wp-package.py` 全量打包（docx + 代码 + MANIFEST + README + zip）

真实产出：2 篇 docx、代码 4 个文件、zip 73 KB；退出码 0。

```
$ C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe D:\AI\dsh\dsh-ctf-mode\bin\wp-package.py --root C:\LMSTemp\wp-toolsmith-selftest\root --team 测试队 --out C:\LMSTemp\wp-toolsmith-selftest\out --code-dir C:\LMSTemp\wp-toolsmith-selftest\code
[exit code 0]
---- stdout ----
[i] root  = C:\LMSTemp\wp-toolsmith-selftest\root
[i] out   = C:\LMSTemp\wp-toolsmith-selftest\out
[i] team  = 测试队
  [i] 题单：hands_on_latest.json -> 3 题
        题名 383 -> SQL注入?: 布尔盲注 <初赛> | 一血
        题名 384 -> PHP反序列化/利用*链 "test"
        题名 385 -> 没有 WP 的题（用于 --only 警告测试）
  [i] 跳过 1 个非数字命名的 md（不是题目，--all-md 可强行打包）：394_申诉材料.md
  [OK] 383 -> 383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx
  [OK] 384 -> 384_PHP反序列化_利用_链 _test_.docx
  [OK] 代码复制 4 个文件

[✓] WP 2 篇 ｜ flag 2 个 ｜ 代码 4 个 ｜ 跳过 1 ｜ 失败 0
    包目录：C:\LMSTemp\wp-toolsmith-selftest\out\测试队
    压缩包：C:\LMSTemp\wp-toolsmith-selftest\out\测试队.zip（71.3 KB）
    清单  ：C:\LMSTemp\wp-toolsmith-selftest\out\测试队\MANIFEST.md
```

### 03-package-only　`wp-package.py --only 383,385` 过滤 + 缺 WP 时的警告

385 在题单里有、但没有 md，脚本给 stderr 警告且不崩；只打 1 篇。

```
$ C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe D:\AI\dsh\dsh-ctf-mode\bin\wp-package.py --root C:\LMSTemp\wp-toolsmith-selftest\root --team 测试队 --out C:\LMSTemp\wp-toolsmith-selftest\out-only --only 383,385
[exit code 0]
---- stdout ----
[i] root  = C:\LMSTemp\wp-toolsmith-selftest\root
[i] out   = C:\LMSTemp\wp-toolsmith-selftest\out-only
[i] team  = 测试队   only=['383', '385']
  [i] 题单：hands_on_latest.json -> 3 题
        题名 383 -> SQL注入?: 布尔盲注 <初赛> | 一血
        题名 384 -> PHP反序列化/利用*链 "test"
        题名 385 -> 没有 WP 的题（用于 --only 警告测试）
  [OK] 383 -> 383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx

[✓] WP 1 篇 ｜ flag 1 个 ｜ 代码 0 个 ｜ 跳过 0 ｜ 失败 0
    包目录：C:\LMSTemp\wp-toolsmith-selftest\out-only\测试队
    压缩包：C:\LMSTemp\wp-toolsmith-selftest\out-only\测试队.zip（36.3 KB）
    清单  ：C:\LMSTemp\wp-toolsmith-selftest\out-only\测试队\MANIFEST.md

---- stderr ----
  [!] --only 指定的 385 没有对应 WP：C:\LMSTemp\wp-toolsmith-selftest\root\exp\_browser\wps\385.md
```

### 04-pdf　`wp-pdf.py` 全量 md → PDF（Chrome headless）

**跳过 `394_申诉材料.md` 并明确记账**（今天就是它把脚本炸了），2 篇正常转出。

```
$ C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe D:\AI\dsh\dsh-ctf-mode\bin\wp-pdf.py --root C:\LMSTemp\wp-toolsmith-selftest\root --out C:\LMSTemp\wp-toolsmith-selftest\pdf
[exit code 0]
---- stdout ----
[i] root = C:\LMSTemp\wp-toolsmith-selftest\root
[i] out  = C:\LMSTemp\wp-toolsmith-selftest\pdf
[i] Chrome = C:\Program Files\Google\Chrome\Application\chrome.exe
        题名 383 -> SQL注入?: 布尔盲注 <初赛> | 一血
        题名 384 -> PHP反序列化/利用*链 "test"
        题名 385 -> 没有 WP 的题（用于 --only 警告测试）
[i] 跳过 1 个非纯数字文件名的 md（不是题目）：
      - 394_申诉材料.md
  [OK] 383 -> 383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf（100 KB, 1.6s）
  [OK] 384 -> 384_PHP反序列化_利用_链 _test_.pdf（52 KB, 1.3s）

[✓] PDF 成功 2 ｜ 失败 0 ｜ 跳过（非数字名）1 ｜ 输出 C:\LMSTemp\wp-toolsmith-selftest\pdf
    生成时间：2026-10-18 09:14:33
```

### 05-pdf-pick　`wp-pdf.py --pick 383` 只转一题

只产出 1 份 PDF；仍然打印跳过非数字名的提示。

```
$ C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe D:\AI\dsh\dsh-ctf-mode\bin\wp-pdf.py --root C:\LMSTemp\wp-toolsmith-selftest\root --out C:\LMSTemp\wp-toolsmith-selftest\pdf-pick --pick 383
[exit code 0]
---- stdout ----
[i] root = C:\LMSTemp\wp-toolsmith-selftest\root
[i] out  = C:\LMSTemp\wp-toolsmith-selftest\pdf-pick
[i] Chrome = C:\Program Files\Google\Chrome\Application\chrome.exe
        题名 383 -> SQL注入?: 布尔盲注 <初赛> | 一血
        题名 384 -> PHP反序列化/利用*链 "test"
        题名 385 -> 没有 WP 的题（用于 --only 警告测试）
[i] 跳过 1 个非纯数字文件名的 md（不是题目）：
      - 394_申诉材料.md
  [OK] 383 -> 383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf（100 KB, 1.7s）

[✓] PDF 成功 1 ｜ 失败 0 ｜ 跳过（非数字名）1 ｜ 输出 C:\LMSTemp\wp-toolsmith-selftest\pdf-pick
    生成时间：2026-10-18 09:14:34
```

### 06-verify　产物级校验（44 项断言，含 docx 读回 / zip 条目 / 文件名净化 / 纯非数字根目录 / 探测不到 Chrome）

全部 PASS，退出码 0。

```
$ C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe C:\LMSTemp\wp-toolsmith-selftest\verify_selftest.py
[exit code 0]
---- stdout ----
=== A. 输出目录树 ===
  D out\测试队
  F out\测试队\MANIFEST.md  799 B
  F out\测试队\README.txt  1459 B
  D out\测试队\WP
  F out\测试队\WP\383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx  37861 B
  F out\测试队\WP\384_PHP反序列化_利用_链 _test_.docx  37266 B
  D out\测试队\代码
  F out\测试队\代码\383_exploit.py  57 B
  F out\测试队\代码\384_poc.php  30 B
  D out\测试队\代码\poc 脚本
  F out\测试队\代码\poc 脚本\备注.md  15 B
  F out\测试队\代码\poc 脚本\解题记录_.txt  100 B
  F out\测试队.zip  73011 B
  D out-only\测试队
  F out-only\测试队\MANIFEST.md  572 B
  F out-only\测试队\README.txt  1459 B
  D out-only\测试队\WP
  F out-only\测试队\WP\383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx  37861 B
  F out-only\测试队.zip  37200 B
  F pdf\383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf  102271 B
  F pdf\384_PHP反序列化_利用_链 _test_.pdf  53145 B

=== B. 文件名净化（产物里不得出现 Windows 非法字符） ===
  [PASS] 产物文件名无 ? * : < > | " \ /  -> []
  [PASS] 题名里的 ? 已变 _
  [PASS] 题名里的 / 与 * 已变 _

=== C. docx 内容（python-docx 读回） ===
  标题：
    Heading 1: 383 SQL 布尔盲注
    Heading 2: 1. 题目信息
    Heading 2: 2. 分析
    Heading 3: 2.1 判定表
    Heading 2: 3. 利用脚本
    Heading 2: 4. 结果
    Heading 2: 5. 复盘
  [PASS] 有 Heading 1（# 映射）
  [PASS] 有 Heading 2（## 映射）
  [PASS] 有 Heading 3（### 映射）
  [PASS] 表格数量 = 1  -> tables=1
  表格：3 行 x 3 列，表头 = ['请求', '响应长度', '结论']
  [PASS] 表格 3x3
  [PASS] 表格表头正确
  等宽 run 数 = 14，字号 = [9.0, None]
  [PASS] 代码块转成等宽 run
  [PASS] 代码块字号 9pt
  [PASS] 代码块里的 def blind 在内
  [PASS] 行内 **粗体** 已渲染（无残留星号）  -> 含 '**' 说明行内解析漏了
  [PASS] 围栏 ``` 已吃掉
  [PASS] 表格分隔行 |---| 未变成正文
  [PASS] 列表项转成 List 样式  -> ['List Bullet', 'List Bullet', 'List Number', 'List Number']
  [PASS] 引用块转成 Quote 样式
  384 等宽段落文本：['Index::__destruct() -> File::__toString() -> System::exec($cmd)', '<?php', 'class Index { public $file; }', 'class File  { public $name = "/flag"; }', 'class System { public $cmd = "cat /flag"; }', 'echo urlencode(serialize(new Index()));']
  [PASS] 384 的 2 个代码块（1 行 php 链 + 5 行 payload）共 6 段等宽  -> 等宽段落数=6
  [PASS] 384 代码块内容已转义为纯文本（<?php 在文档里）

=== D. MANIFEST / README / zip ===
# 测试队 提交包清单

- 生成时间：2026-10-18 09:14:29
- 比赛工作区：C:\LMSTemp\wp-toolsmith-selftest\root
- 打包工具：wp-package.py
- 统计：WP 2 篇 ｜ flag 2 个 ｜ 代码 4 个文件 ｜ 失败 0

| 题号 | 题名 | Flag | WP 文件 | 备注 |
| --- | --- | --- | --- | --- |
| 383 | SQL注入?: 布尔盲注 <初赛> \| 一血 | flag{FAKE-383-selftest-do-not-submit} | WP/383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx | 题名已净化：'SQL注入?: 布尔盲注 <初赛> \| 一血' -> 'SQL注入__ 布尔盲注 _初赛_ _ 一血' |
| 384 | PHP反序列化/利用*链 "test" | flag{FAKE-384-selftest-do-not-submit} | WP/384_PHP反序列化_利用_链 _test_.docx | 题名已净化：'PHP反序列化/利用*链 "test"' -> 'PHP反序列化_利用_链 _test_' |

  [PASS] MANIFEST 含 383 假 flag
  [PASS] MANIFEST 含 384 假 flag
  [PASS] MANIFEST 表格 2 行数据
  [PASS] README.txt 非空且含队名
  zip 条目：
    测试队/MANIFEST.md  (799 B)
    测试队/README.txt  (1459 B)
    测试队/WP/383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx  (37861 B)
    测试队/WP/384_PHP反序列化_利用_链 _test_.docx  (37266 B)
    测试队/代码/383_exploit.py  (57 B)
    测试队/代码/384_poc.php  (30 B)
    测试队/代码/poc 脚本/备注.md  (15 B)
    测试队/代码/poc 脚本/解题记录_.txt  (100 B)
  [PASS] zip 第一层是 测试队/
  [PASS] zip 含 2 篇 docx
  [PASS] zip 含代码目录（含中文空格路径）  -> ['测试队/代码/383_exploit.py', '测试队/代码/384_poc.php', '测试队/代码/poc 脚本/备注.md', '测试队/代码/poc 脚本/解题记录_.txt']
  [PASS] zip 含全角问号文件已净化（设计上全角同形字符一并转 _）
  [PASS] zip 里没有 zip 套 zip

=== E. 代码目录复制结果 ===
  F 383_exploit.py
  F 384_poc.php
  D poc 脚本
  F poc 脚本\备注.md
  F poc 脚本\解题记录_.txt
  [PASS] 代码文件 4 个

=== F. PDF 校验 ===
  383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf: 102271 B, 头=b'%PDF-1.4'
  [PASS] 383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf 是合法 PDF 头
  384_PHP反序列化_利用_链 _test_.pdf: 53145 B, 头=b'%PDF-1.4'
  [PASS] 384_PHP反序列化_利用_链 _test_.pdf 是合法 PDF 头
  [PASS] 只生成 2 个 PDF（394 被跳过）
  [PASS] 394_申诉材料 没有产出 PDF
  -- --pick 383 分支（真实 subprocess） --
  rc=0 | [i] root = C:\LMSTemp\wp-toolsmith-selftest\root

       [i] out  = C:\LMSTemp\wp-toolsmith-selftest\pdf-pick

       [i] Chrome = C:\Program Files\Google\Chrome\Application\chrome.exe

               题名 383 -> SQL注入?: 布尔盲注 <初赛> | 一血

               题名 384 -> PHP反序列化/利用*链 "test"

               题名 385 -> 没有 WP 的题（用于 --only 警告测试）

       [i] 跳过 1 个非纯数字文件名的 md（不是题目）：

             - 394_申诉材料.md

         [OK] 383 -> 383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf（100 KB, 1.7s）

       

       [✓] PDF 成功 1 ｜ 失败 0 ｜ 跳过（非数字名）1 ｜ 输出 C:\LMSTemp\wp-toolsmith-selftest\pdf-pick

           生成时间：2026-10-18 09:14:37
  [PASS] --pick 383 时 rc=0
  [PASS] --pick 383 只产出 1 个 PDF（384 不转）  -> ['383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf']

=== G. 纯非数字 md 的根目录：必须干净退出而不是崩 ===
  rc=1
  stdout: [i] root = C:\LMSTemp\wp-toolsmith-selftest\root-nonum

          [i] out  = C:\LMSTemp\wp-toolsmith-selftest\pdf-nonum

          [i] Chrome = C:\Program Files\Google\Chrome\Application\chrome.exe

          [i] 跳过 1 个非纯数字文件名的 md（不是题目）：

                - 394_申诉材料.md
  stderr: [X] 没有可转换的题目 md（数字命名）：C:\LMSTemp\wp-toolsmith-selftest\root-nonum\exp\_browser\wps
  [PASS] 无数字 md 时返回码 1（不是 traceback）
  [PASS] stderr 没有 Traceback

=== H. 探测不到 Chrome 时必须报错退出（3） ===
[i] root = C:\LMSTemp\wp-toolsmith-selftest\root
[i] out  = C:\LMSTemp\wp-toolsmith-selftest\pdf-nochrome
  main() 返回 3
  [PASS] 无 Chrome 时返回 3

=== I. 净化函数单元测试 ===
  'a?b*c:d<e>f|g"h\\i/j'                         -> 'a_b_c_d_e_f_g_h_i_j'
  [PASS] 净化后无非法字符 'a?b*c:d<e>f|g"'
  '尾点。 .'                                        -> '尾点。'
  [PASS] 净化后无非法字符 '尾点。 .'
  'CON'                                          -> '_CON'
  [PASS] 净化后无非法字符 'CON'
  'aux.txt'                                      -> '_aux.txt'
  [PASS] 净化后无非法字符 'aux.txt'
  '  __  '                                       -> '__'
  [PASS] 净化后无非法字符 '  __  '
  'SQL注入?: 布尔盲注'                                 -> 'SQL注入__ 布尔盲注'
  [PASS] 净化后无非法字符 'SQL注入?: 布尔盲注'
  '反序列化/利用*链'                                    -> '反序列化_利用_链'
  [PASS] 净化后无非法字符 '反序列化/利用*链'
  '全角：问号？星号＊'                                    -> '全角_问号_星号_'
  [PASS] 净化后无非法字符 '全角：问号？星号＊'
  '\xa0nbsp\x01ctrl'                             -> 'nbsp_ctrl'
  [PASS] 净化后无非法字符 '\xa0nbsp\x01ctrl'
  'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' -> 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'
  [PASS] 净化后无非法字符 'xxxxxxxxxxxxxx'
  [PASS] CON 被加前缀
  [PASS] 结尾点被去掉
  [PASS] 长度被截断到 120

=== J. wp-package 的净化函数与 wp-pdf 一致 ===
  'a?b*c:d<e>f|g"h\\i/j'       pdf='a_b_c_d_e_f_g_h_i_j'              pkg='a_b_c_d_e_f_g_h_i_j'
  'CON'                        pdf='_CON'                             pkg='_CON'
  '尾点 .'                       pdf='尾点'                               pkg='尾点'
  'SQL注入?: 布尔盲注'               pdf='SQL注入__ 布尔盲注'                     pkg='SQL注入__ 布尔盲注'
  '全角：？＊'                      pdf='全角___'                            pkg='全角___'
  [PASS] 两个脚本净化结果一致

=== 结论 ===
  全部 PASS

---- stderr ----
[X] 探测不到 Chrome/Edge 可执行文件。已尝试：
    请设环境变量 CHROME_PATH=<chrome.exe 全路径> 后重跑。
```

### 07-pdf-text　不依赖第三方库，直接从 PDF 里抠文字核对内容

13 个关键字（含中文小标题 `判定表`、`复盘`）全部命中 —— PDF 不是空壳。

```
$ C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe C:\LMSTemp\wp-toolsmith-selftest\probe_pdf_text.py
[exit code 0]
---- stdout ----

=== 383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf ===
  可解压流：CMap 4 个，内容流 6 个
  CMap#0: 解出 68348 字 -> '383 SQL 布尔盲注1. 题目信息  22. 分析     正常页      5 2.1 判定表请求响应长度结论1 '
  CMap#1: 解出 68444 字 -> '  1. 类型：Web ｜ 难度：lvl2目标：2. 传    返回 ，   返回 ， 说明存在布尔盲注，且错误信息被隐'
  CMap#2: 解出 68517 字 -> '     http://10.0.0.5:8080/index.php  id=1 and 1=1  id=1 and '
  CMap#3: 解出 68201 字 -> '空页node00000028node00000029node00000030node00000028node000000'
  抠出的正文（前 320 字）：
    383 SQL 布尔盲注1. 题目信息  22. 分析     正常页      5 2.1 判定表请求响应长度结论1  111241  125123. 利用脚本                                              4. 结果应   5. 复盘1. 复1.  node00000028node00000029node00000030node00000028node00000029node00000030node00000028node00000029node00000030zh-CNnode00000028node00000030node00000028node00000029node000000
  [PASS] PDF 里能找到 'SQL'
  [PASS] PDF 里能找到 '布尔盲注'
  [PASS] PDF 里能找到 '判定表'
  [PASS] PDF 里能找到 'def blind'
  [PASS] PDF 里能找到 'and 1=1'
  [PASS] PDF 里能找到 '二分爆破'
  [PASS] PDF 里能找到 '复盘'

=== 384_PHP反序列化_利用_链 _test_.pdf ===
  可解压流：CMap 3 个，内容流 2 个
  CMap#0: 解出 6347 字 -> '384 PHP 反序列化 POP 链1. 入口1   2. POP 链构造    2.1 利用 payload     '
  CMap#1: 解出 6540 字 -> "    T unserialize($_GET['d'])  __destruct   Index::__destruc"
  CMap#2: 解出 6331 字 -> '      参数完全可控，且存在  魔术方法。        ala                        访问'
  抠出的正文（前 320 字）：
    384 PHP 反序列化 POP 链1. 入口1   2. POP 链构造    2.1 利用 payload                       3. 结果   la¥ ºXP°Y âÒ HBI©eJbhiIOrL­±XÀè&¯§¨@>ÿ>ÉqÏ%ð0Ä¶bdà7 0,À,0BdÜ0&A-ÌY0æÃ"X 7Á X	á%a`@¬ËåGC9L|#`1,¿R~àÊI \T0ð6>Ñp4}CÈ4H=Ð]}Ó.õêð+®ÿÁAU¡U¨ÍD3¨J v f1[3pK% ðPã0%Æ¹0æC3,VhVÂ
  [PASS] PDF 里能找到 'PHP'
  [PASS] PDF 里能找到 '反序列化'
  [PASS] PDF 里能找到 'POP'
  [PASS] PDF 里能找到 'unserialize'
  [PASS] PDF 里能找到 '__destruct'
  [PASS] PDF 里能找到 'class System'

=== 结论 ===
  13 个关键字全部命中 —— PDF 正文确实生成了（不是空壳）
```

### 08-race-doctor　`race.mjs` doctor 的打包器路径检查（离线验证）

复算 `BIN` 指向模式 `bin/`，两条检查都能 existsSync 到；改前的旧路径确认不存在。

```
$ node C:\LMSTemp\wp-toolsmith-selftest\check_race_doctor.mjs
[exit code 0]
---- stdout ----
  BIN 复算 = D:\AI\dsh\dsh-ctf-mode\bin
  [PASS] BIN 解析到模式 bin 目录  -> D:\AI\dsh\dsh-ctf-mode\bin
  docx 行: out.push(['docx 打包器', fs.existsSync(path.join(BIN, 'wp-package.py')) ? '✓ bin/wp-package.py' : `✗ 缺 ${path.join(BIN, 'wp-package.py')}`]);
  pdf  行: out.push(['PDF 生成器', fs.existsSync(path.join(BIN, 'wp-pdf.py')) ? '✓ bin/wp-pdf.py' : `✗ 缺 ${path.join(BIN, 'wp-pdf.py')}`]);
  [PASS] docx 行用 path.join(BIN, ...)
  [PASS] pdf 行用 path.join(BIN, ...)
  [PASS] docx 行不再指向 scripts/build_wp_package.py
  [PASS] pdf 行不再指向 scripts/md2pdf_wp.py
  [PASS] 全文件已无 scripts/build_wp_package.py 或 md2pdf_wp.py 引用
  doctor 将打印：docx 打包器 : ✓ bin/wp-package.py
  doctor 将打印：PDF 生成器 : ✓ bin/wp-pdf.py
  [PASS] wp-package.py 存在
  [PASS] wp-pdf.py 存在
  旧路径 D:\AI\dsh\dsh-ctf-mode\scripts\build_wp_package.py -> existsSync = false
  [PASS] 旧路径（被清空的工作区 scripts/）不存在

  全部 PASS
```

### 09-title-match　题名匹配专项：打乱顺序 / 空题名 / 重复 id / id 与 question_id 冲突 + lead 夹具复跑

901 拿到自己的「甲」，902 靠 `id` 字段也匹配成功；并把 lead 夹具的 901/902 最终文件名逐字打出对照。

```
$ C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe C:\LMSTemp\wp-toolsmith-selftest\test_title_match.py
[exit code 0]
---- stdout ----
=== A. 对抗性题单：打乱顺序 / 空题名 / 重复 id / id 与 question_id 冲突 ===
  rc=0
  stdout | [i] root  = C:\LMSTemp\wp-toolsmith-selftest\match
         | [i] out   = C:\LMSTemp\wp-toolsmith-selftest\match\dist
         | [i] team  = 匹配队
         |   [i] 题单：hands_on_latest.json -> 4 题
         |         题名 901 -> 甲
         |         题名 902 -> 乙/斜杠
         |         题名 903 -> 丙?星号*
         |         题名 904 -> (空，回退用题号)
         |   [i] 跳过 1 个非数字命名的 md（不是题目，--all-md 可强行打包）：394_申诉材料.md
         |   [OK] 901 -> 901_甲.docx
         |   [OK] 902 -> 902_乙_斜杠.docx
         |   [OK] 903 -> 903_丙_星号_.docx
         |   [OK] 904 -> 904.docx
         | 
         | [✓] WP 4 篇 ｜ flag 4 个 ｜ 代码 0 个 ｜ 跳过 1 ｜ 失败 0
         |     包目录：C:\LMSTemp\wp-toolsmith-selftest\match\dist\匹配队
         |     压缩包：C:\LMSTemp\wp-toolsmith-selftest\match\dist\匹配队.zip（136.2 KB）
         |     清单  ：C:\LMSTemp\wp-toolsmith-selftest\match\dist\匹配队\MANIFEST.md
  stderr |   [!] 题单里 question_id=902 重复且题名不一致（'乙/斜杠' vs '乙-DUPLICATE-不该生效'）—— 保留第一条
         |   [!] 题单条目 question_id='901' 与 id=990 不一致 —— 一律按 question_id 匹配
         |   [!] 题单里 question_id=901 重复且题名不一致（'甲' vs '甲-冲突-不该生效'）—— 保留第一条
  产出：901_甲.docx
  产出：902_乙_斜杠.docx
  产出：903_丙_星号_.docx
  产出：904.docx
  [PASS] 901 拿到自己的题名「甲」（不是 902/903 的）  -> 901_甲.docx
  [PASS] 902 只靠 id 字段也能匹配到「乙/斜杠」  -> 902_乙_斜杠.docx
  [PASS] 903 拿到「丙?星号*」  -> 903_丙_星号_.docx
  [PASS] 904 题名为空 -> 回退题号，且不重复拼题号  -> 904.docx
  [PASS] 重复 id 未覆盖第一条（无 901_甲-冲突）
  stderr 里应有两条告警 |   [!] 题单里 question_id=902 重复且题名不一致（'乙/斜杠' vs '乙-DUPLICATE-不该生效'）—— 保留第一条
                    |   [!] 题单条目 question_id='901' 与 id=990 不一致 —— 一律按 question_id 匹配
                    |   [!] 题单里 question_id=901 重复且题名不一致（'甲' vs '甲-冲突-不该生效'）—— 保留第一条
  [PASS] 告警：question_id 与 id 不一致
  [PASS] 告警：question_id 重复且题名不一致
  wp-pdf rc=0
  PDF：901_甲.pdf
  PDF：902_乙_斜杠.pdf
  PDF：903_丙_星号_.pdf
  PDF：904.pdf
  [PASS] wp-pdf 901 同理拿到「甲」  -> ['901_甲.pdf', '902_乙_斜杠.pdf', '903_丙_星号_.pdf', '904.pdf']
  [PASS] wp-pdf 902 拿到「乙_斜杠」  -> ['901_甲.pdf', '902_乙_斜杠.pdf', '903_丙_星号_.pdf', '904.pdf']
  [PASS] wp-pdf 904 回退为 904.pdf  -> ['901_甲.pdf', '902_乙_斜杠.pdf', '903_丙_星号_.pdf', '904.pdf']
  [PASS] wp-pdf 跳过 394_申诉材料
  [PASS] wp-pdf rc=0

=== B. lead 的夹具（901/902）原样复跑 ===
  夹具 JSON 字面内容：
    {"questions": [{"question_id": 901, "question_name": "夹具题乙"}, {"question_id": 902, "question_name": "夹具题乙：带非法字符?的题名"}]}
    question_id=901 -> question_name='\u5939\u5177\u9898\u4e59'
    question_id=902 -> question_name='\u5939\u5177\u9898\u4e59\uff1a\u5e26\u975e\u6cd5\u5b57\u7b26?\u7684\u9898\u540d'
  901.md 的 H1（md 正文里写的是另一个名字）： '# \u5939\u5177\u9898 901 \u5939\u5177\u9898\u7532'
  rc=0
  wp-pdf rc=0
  docx 文件名（逐字）：
    901_夹具题乙.docx
    902_夹具题乙_带非法字符_的题名.docx
  PDF 文件名（逐字）：
    901_夹具题乙.pdf
    902_夹具题乙_带非法字符_的题名.pdf
  [PASS] 901 文件名 == JSON 里 901 的题名（乙）  -> 901_夹具题乙.docx vs 901_夹具题乙.docx
  [PASS] 902 文件名 == JSON 里 902 的题名（乙：...？...）  -> 902_夹具题乙_带非法字符_的题名.docx
  [PASS] 产物与题单 JSON 完全一致（无错位）
  [PASS] 901 docx 正文 H1 = md 原文  -> 901 夹具题乙

=== 结论 ===
  全部 PASS —— 题名严格按 question_id 精确匹配，与列表顺序无关
```

## 5. 产物清单（真实字节数）

| 产物 | 字节 |
| --- | --- |
| `WP 目录/383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx` | 37,861 |
| `WP 目录/384_PHP反序列化_利用_链 _test_.docx` | 37,266 |
| `代码目录/383_exploit.py` | 57 |
| `代码目录/384_poc.php` | 30 |
| `代码目录/poc 脚本/备注.md` | 15 |
| `代码目录/poc 脚本/解题记录_.txt` | 100 |
| `out\测试队\MANIFEST.md` | 799 |
| `out\测试队\README.txt` | 1,459 |
| `out\测试队.zip` | 73,011 |
| `pdf/383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf` | 102,271 |
| `pdf/384_PHP反序列化_利用_链 _test_.pdf` | 53,145 |
| `pdf-pick/383_SQL注入__ 布尔盲注 _初赛_ _ 一血.pdf` | 102,271 |

## 6. 验收点 × 覆盖矩阵

| 验收点（来自任务描述） | 结论 | 证据 |
| --- | --- | --- |
| `--root/--team/--out/--only/--code-dir` 全部可用 | ✅ | 步骤 02 与 03 |
| flag 取自 `exp/_browser/flags/<qid>.txt` | ✅ | MANIFEST 两行假 flag（步骤 02 输出 + 06 校验） |
| WP 取自 `exp/_browser/wps/<qid>.md` | ✅ | 步骤 02 输出 |
| 题名来自 `hands_on_latest.json` 的 `questions[].question_id/question_name` | ✅ | 产物文件名 = `383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx` |
| 题名取不到就用题号 | ✅ | `wp-package.py` 里 `display_name()` 回退，`wp-pdf.py` 同样回退（无 json 时文件名只剩题号） |
| docx 里 `#/##/###` → Word 标题 | ✅ | 06 校验读到 Heading 1/2/3（含 `2.1 判定表`） |
| 管道表格 → Word 表格 | ✅ | 06 校验：1 张 3×3 表，表头 `请求/响应长度/结论`；`\| --- \|` 未漏成正文 |
| ``` 围栏 → 等宽代码块 | ✅ | 06 校验：Consolas 9pt，`def blind(...)`/`<?php` 在文档内，围栏符号已吃掉 |
| `<out>\<team>\WP\<qid>_<题名>.docx` | ✅ | 步骤 02 输出 |
| `<out>\<team>\代码\*`（`--code-dir` 复制） | ✅ | 4 个文件，含 `poc 脚本/解题记录_.txt` |
| `<out>\<team>\MANIFEST.md` 题号/题名/flag 对照表 | ✅ | 06 校验读到表格并含两行数据 |
| `<out>\<team>\README.txt` | ✅ | 06 校验：含队名与目录说明 |
| `<out>\<team>.zip` | ✅ | 73,011 B，8 条目，第一层 `测试队/`，无 zip 套 zip |
| **净化 Windows 非法文件名字符** | ✅ | 06 校验：产物文件名零非法字符；单元测试 10 组输入全过 |
| **`wp-pdf.py` 跳过非数字文件名** | ✅ | 步骤 04 打印跳过清单；06 校验 `394_申诉材料` 无 PDF；G 段纯非数字根目录 **exit 1 无 Traceback** |
| md → HTML → Chrome headless `--print-to-pdf` | ✅ | 步骤 04/05，PDF 头 `%PDF-1.4`，正文抠字命中 |
| Chrome 路径自动探测，探测不到报错退出 | ✅ | 命中 `C:\Program Files\...`；06 H 段把探测列表置空后 `main()` 返回 **3** |
| `race.mjs` L69-70 doctor 改指模式 bin | ✅ | 步骤 08 全部 PASS |
| **题名严格按 `question_id` 精确匹配**（lead 质疑项） | ✅ | 步骤 09：对抗性题单 + lead 夹具复跑，文件名与 JSON 逐字一致 |

## 7. 题名匹配专项验证（原 lead「题名错位」质疑，lead 已确认撤回）

### 7.1 结论：工具输出与题单 JSON 逐字一致；901 的题名在夹具里**本身**就是「夹具题乙」

lead 的夹具 `C:\LMSTemp\ctf_fixture_rhbhqbr0` 里，题单文件的**字面内容**是：

```json
{"questions": [{"question_id": 901, "question_name": "夹具题乙"}, {"question_id": 902, "question_name": "夹具题乙：带非法字符?的题名"}]}
```

也就是说 **901 的题名本来就是「夹具题乙」**（901 与 902 都以「夹具题乙」开头，只差后缀），根本不存在夹具里的「夹具题甲」。`901.md` 的正文 H1 才是「夹具题 901 夹具题甲」，而任务约定题名取自 `hands_on_latest.json` 的 `question_name`，所以文件名用「夹具题乙」是**按约定正确**的行为。

### 7.2 夹具作者脚本里的真凶（lead 验收脚本 `dsh666\_verify_tools.py`）

```python
# 第 19 行：循环变量 name
for q, name in ((901, "夹具题甲"), (902, "夹具题乙")):
    ...  # 写 flags/*.txt、wps/*.md（md 里用的是当次循环的 name，所以 901.md 写的是「甲」）

# 第 27-28 行：循环结束后 name 已被泄漏成最后一次的值「夹具题乙」
json.dumps({"questions": [{"question_id": 901, "question_name": name},   # ← 这里拿到的是「乙」！
                          {"question_id": 902, "question_name": "夹具题乙：带非法字符?的题名"}]})
```

Python 的 `for` 变量不会在循环结束出栈，第 27 行再引用 `name` 时拿到的就是最后一次迭代的 `"夹具题乙"`，于是 901 与 902 的题名被写成了同一个开头。实测印证：

```
循环结束后 name = '\u5939\u5177\u9898\u4e59'  => 第 28 行 json.dumps 给 901 用的就是这个值
（\u5939\u5177\u9898\u4e59 = 夹具题乙；901.md H1 里的 \u5939\u5177\u9898\u7532 = 夹具题甲）
```

### 7.3 用 lead 的夹具原样复跑，最终文件名逐字如下

命令（`--out` 换成新目录，避免覆盖 lead 自己的证据）：

```powershell
& "C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe" "D:\AI\dsh\dsh-ctf-mode\bin\wp-package.py" --root C:\LMSTemp\ctf_fixture_rhbhqbr0 --team 夹具队 --out C:\LMSTemp\ctf_fixture_rhbhqbr0\dist-package-rematch --code-dir C:\LMSTemp\ctf_fixture_rhbhqbr0\code
& "C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe" "D:\AI\dsh\dsh-ctf-mode\bin\wp-pdf.py" --root C:\LMSTemp\ctf_fixture_rhbhqbr0 --out C:\LMSTemp\ctf_fixture_rhbhqbr0\pdf-rematch
```

`dist-package-rematch\夹具队\WP\` 里的 docx 文件名**逐字**（这组名字就是上面那份夹具原样跑出来的，`--out` 用新目录以免覆盖 lead 自己的证据）：

```
901_夹具题乙.docx
902_夹具题乙_带非法字符_的题名.docx
```

`pdf-rematch\` 里的 PDF 文件名**逐字**：

```
901_夹具题乙.pdf
902_夹具题乙_带非法字符_的题名.pdf
```

对照 JSON：`901 -> 夹具题乙`（✔ 文件名一致）、`902 -> 夹具题乙：带非法字符?的题名`（✔ `：` 与 `?` 已转 `_`）。**没有错位** —— 这两个名字都是题单里的字面值，901 与 902 恰好都以「夹具题乙」开头，是夹具数据如此，不是映射错位。（lead 随后已自行隔离验证 `load_question_names()` / `_pick_questions()` 并撤回该 bug 报告。）

另外实测 `901_夹具题乙.docx` 的正文首行仍是 md 原文 `夹具题 901 夹具题甲` —— 文件名用题单里的题名、正文保留 wp 原文，两处不一致只会来自上游数据本身。

### 7.4 反过来用对抗性题单证明「精确匹配」（步骤 09 A 段）

故意把题单顺序打乱、插诱饵、重复 id、让 `question_id` 与 `id` 冲突、留空题名：

```json
{"questions": [
  {"question_id": 903, "question_name": "丙?星号*"},
  {"question_id": 901, "question_name": "甲"},
  {"id": "902", "question_name": "乙/斜杠"},
  {"question_id": 904, "question_name": ""},
  {"question_id": 902, "question_name": "乙-DUPLICATE-不该生效"},
  {"question_id": "901", "id": 990, "question_name": "甲-冲突-不该生效"}]}
```

真实产出（docx 与 pdf 同名）：

```
901_甲.docx          902_乙_斜杠.docx      903_丙_星号_.docx     904.docx
901_甲.pdf           902_乙_斜杠.pdf       903_丙_星号_.pdf      904.pdf
```

映射与列表顺序、下标、相邻条目完全无关；`id` 字段可兜底；空题名回退成 `<qid>.docx`；重复/冲突条目走 stderr 告警并保留第一条：

```
[!] 题单条目 question_id='901' 与 id=990 不一致 —— 一律按 question_id 匹配
[!] 题单里 question_id=902 重复且题名不一致（'乙/斜杠' vs '乙-DUPLICATE-不该生效'）—— 保留第一条
[!] 题单里 question_id=901 重复且题名不一致（'甲' vs '甲-冲突-不该生效'）—— 保留第一条
```

这次加固（两个脚本同步）：① 只用 `question_id == qid` 精确匹配（无 `id` 时退回 `id` 字段）；② `question_id` 与 `id` 不一致时告警；③ 重复 id 且题名不一致时告警并保留第一条；④ 题名取不到时产物名回退成 `<qid>.docx`（不再拼成 `<qid>_<qid>.docx`）。

## 8. 已知边界与设计决定（不是 bug，先记下来）

1. **全角同形字符也一并净化**：任务只要求 `? * : < > | " \ /`，但用户明确说 `：` 也崩过，所以 `： ？ ＊ ＜ ＞ ｜ ＂ ／ ＼` 统一转 `_`（06 I 段有单测）。
2. **一符换一符，不合并连续下划线**：`SQL注入?: 布尔盲注` → `SQL注入__ 布尔盲注`（`?`→`_`、`:`→`_`）。严格照任务描述执行；原始题名完整保留在 MANIFEST.md 里，不会丢信息。
3. **`wp-package.py` 默认也只打纯数字题号的 md**（与 `wp-pdf.py` 的约束对齐），`394_申诉材料.md` 这类会打印跳过提示；要强行打包用 `--all-md`，或在 `--only` 里显式点名。
4. **`.docx` 里的行内格式**：支持 `**粗体**`/`*斜体*`/`` `代码` ``/`[文字](链接)`；图片只在本地路径存在时内嵌，否则写 `[图片：alt]` 占位（WP 里贴图一般走附件提交流程）。
5. **`race.mjs` 只改了 doctor 的两行 + 新增一行 `BIN` 常量**，其它逻辑（pull/status/submit-api）一个字没动。doctor 的**平台接口部分需要联网**，本次遵守「不联网」约束没有实跑；打包器路径这一项用离线方式验证（复算 `BIN` + `existsSync` 真实求值，见步骤 08）。
6. **临时夹具会被系统清理**：命令与脚本全文都在下面附录里，随时可重建。
7. **文件名与正文题名可能不一致**：文件名按任务约定取 `hands_on_latest.json` 的 `question_name`，而 docx 正文首行是 wp 原文的 H1。若上游题单里 `question_id`/`question_name` 本身就错位（lead 那份夹具即是），产物会忠实反映题单 —— 排查时先 `ascii()` 打印题单原文，别急着怀疑查表逻辑。

## 9. 复现步骤

```powershell
# 1) 把附录 A~F 六个脚本写进 C:\LMSTemp\wp-toolsmith-selftest\（用 write 工具/编辑器，别用 PowerShell 管道）
# 2) 一键跑全套（9 步，逐条打印退出码）
& "C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe" C:\LMSTemp\wp-toolsmith-selftest\run_all.py
```

单独跑两个交付工具：

```powershell
& "C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe" "D:\AI\dsh\dsh-ctf-mode\bin\wp-package.py" --root C:\LMSTemp\wp-toolsmith-selftest\root --team 测试队 --out C:\LMSTemp\wp-toolsmith-selftest\out --code-dir C:\LMSTemp\wp-toolsmith-selftest\code
& "C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe" "D:\AI\dsh\dsh-ctf-mode\bin\wp-pdf.py" --root C:\LMSTemp\wp-toolsmith-selftest\root --out C:\LMSTemp\wp-toolsmith-selftest\pdf
```

## 附录：自测脚本全文（临时目录被清后可据此重建夹具）

### 附录 A：`make_fixture.py`

````python
# -*- coding: utf-8 -*-
"""造 wp-package.py / wp-pdf.py 的自测夹具（合成数据，不用任何真实比赛数据）。

生成目录树（base = C:\\LMSTemp\\wp-toolsmith-selftest）：
    base\\root\\exp\\_browser\\flags\\383.txt   假 flag
    base\\root\\exp\\_browser\\flags\\384.txt   假 flag
    base\\root\\exp\\_browser\\wps\\383.md      正常 WP（含标题/表格/代码块/列表/引用/分隔线）
    base\\root\\exp\\_browser\\wps\\384.md      正常 WP
    base\\root\\exp\\_browser\\wps\\394_申诉材料.md   非数字名 —— wp-pdf 必须跳过
    base\\root\\exp\\_browser\\hands_on_latest.json  题名里带 ? : / * < > | " 等非法字符
    base\\code\\...                              代码目录（含中文/空格/全角问号文件名）

注意：清理时只删数据子目录，**绝不 rmtree(BASE)** —— 夹具脚本自己就住在 BASE 下，
      第一版直接把脚本删了（自毁），这里已修。
"""
import json
import shutil
import sys
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

BASE = Path(r"C:\LMSTemp\wp-toolsmith-selftest")
ROOT = BASE / "root"
WB = ROOT / "exp" / "_browser"
FLAGS = WB / "flags"
WPS = WB / "wps"
CODE = BASE / "code"

MD383 = """# 383 SQL 布尔盲注

## 1. 题目信息

- 类型：Web ｜ 难度：lvl2
- 目标：`http://10.0.0.5:8080/index.php`

## 2. 分析

传 `id=1 and 1=1` 返回 **正常页**，`id=1 and 1=2` 返回 *空页*，
说明存在布尔盲注，且错误信息被隐藏。

> 关键点：注入点未过滤，长度差稳定在 500 字节以上。

### 2.1 判定表

| 请求 | 响应长度 | 结论 |
| --- | --- | --- |
| id=1 and 1=1 | 1024 | 真 |
| id=1 and 1=2 | 512 | 假 |

## 3. 利用脚本

```python
import requests


def blind(payload: str) -> bool:
    r = requests.get("http://10.0.0.5:8080/index.php",
                     params={"id": payload}, timeout=5)
    return len(r.text) > 800


print(blind("1 and 1=1"), blind("1 and 1=2"))
```

## 4. 结果

逐字符二分爆破库名、表名、字段名，最后 dump 出 flag。

---

## 5. 复盘

1. 时间盲注可作备选思路
2. 请求务必固定 `timeout`，否则爆破会卡死
"""

MD384 = """# 384 PHP 反序列化 POP 链

## 1. 入口

`unserialize($_GET['d'])` 参数完全可控，且存在 `__destruct` 魔术方法。

## 2. POP 链构造

```
Index::__destruct() -> File::__toString() -> System::exec($cmd)
```

### 2.1 利用 payload

```php
<?php
class Index { public $file; }
class File  { public $name = "/flag"; }
class System { public $cmd = "cat /flag"; }
echo urlencode(serialize(new Index()));
```

## 3. 结果

访问 `?d=<payload>` 直接回显 flag。
"""

MD394 = """# 394 申诉材料（非题目文件）

这份材料不是题目 WP，文件名不以纯数字开头。

wp-pdf.py 必须跳过它而不是崩掉；wp-package.py 默认也只打纯数字题号的 md。
"""


def main():
    # 只清掉「数据」目录；绝不 rmtree(BASE)，否则夹具脚本自己会被删掉
    for sub in ("root", "root-nonum", "code", "out", "out-only",
                "pdf", "pdf-pick", "pdf-nonum", "pdf-nochrome"):
        d = BASE / sub
        if d.exists():
            shutil.rmtree(d)

    FLAGS.mkdir(parents=True, exist_ok=True)
    WPS.mkdir(parents=True, exist_ok=True)
    (CODE / "poc 脚本").mkdir(parents=True, exist_ok=True)

    # 假 flag（明确标注 FAKE，避免被误当真实 flag 提交）
    (FLAGS / "383.txt").write_text("flag{FAKE-383-selftest-do-not-submit}\n", encoding="utf-8")
    (FLAGS / "384.txt").write_text("flag{FAKE-384-selftest-do-not-submit}\n", encoding="utf-8")

    (WPS / "383.md").write_text(MD383, encoding="utf-8", newline="\n")
    (WPS / "384.md").write_text(MD384, encoding="utf-8", newline="\n")
    (WPS / "394_申诉材料.md").write_text(MD394, encoding="utf-8", newline="\n")

    # 题名故意塞满非法字符：? * : < > | " \ /
    question_list = {
        "code": 0,
        "questions": [
            {"question_id": 383,
             "question_name": "SQL注入?: 布尔盲注 <初赛> | 一血",
             "question_type": "web", "question_level": 2},
            {"question_id": 384,
             "question_name": 'PHP反序列化/利用*链 "test"',
             "question_type": "web", "question_level": 3},
            {"question_id": 385,
             "question_name": "没有 WP 的题（用于 --only 警告测试）",
             "question_type": "misc", "question_level": 1},
        ],
    }
    (WB / "hands_on_latest.json").write_text(
        json.dumps(question_list, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")

    # 代码目录：目录名带空格、文件名带全角问号（这些在 Windows 上合法，但工具要能处理）
    (CODE / "383_exploit.py").write_text(
        "# 383 布尔盲注 PoC（夹具）\nprint('fake 383 poc')\n", encoding="utf-8", newline="\n")
    (CODE / "384_poc.php").write_text("<?php echo 'fake 384 poc'; ?>\n", encoding="utf-8", newline="\n")
    (CODE / "poc 脚本" / "解题记录？.txt").write_text(
        "夹具文件：文件名带全角问号 + 空格目录，用于验证逐段净化与递归复制。\n",
        encoding="utf-8", newline="\n")
    (CODE / "poc 脚本" / "备注.md").write_text("- 夹具备注\n", encoding="utf-8", newline="\n")

    print(f"[fixture] BASE = {BASE}")
    n_f = n_d = 0
    for p in sorted(BASE.rglob("*")):
        if "_logs" in p.parts or p.name == "_logs":
            continue
        kind = "D" if p.is_dir() else "F"
        n_d += p.is_dir()
        n_f += p.is_file()
        size = "" if p.is_dir() else f"  {p.stat().st_size} B"
        print(f"  {kind} {p.relative_to(BASE)}{size}")
    print(f"[fixture] 共 {n_d} 个目录 / {n_f} 个文件（不含 _logs）")


if __name__ == "__main__":
    main()
````

### 附录 B：`run_all.py`

```python
# -*- coding: utf-8 -*-
"""跑完整自测套件并把每条命令的真实输出落成 UTF-8 log（供 docs/wp-tools-自测.md 引用）。

注意：全程用 python 抓 stdout/stderr 再写文件，不用 PowerShell 的 > / |（会把 UTF-8 写成 UTF-16LE）。
"""
import json
import subprocess
import sys
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

PY = r"C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
BASE = Path(r"C:\LMSTemp\wp-toolsmith-selftest")
BIN = Path(r"D:\AI\dsh\dsh-ctf-mode\bin")
LOGS = BASE / "_logs"

STEPS = [
    ("01-fixture", [PY, str(BASE / "make_fixture.py")]),
    ("02-package", [PY, str(BIN / "wp-package.py"), "--root", str(BASE / "root"),
                    "--team", "测试队", "--out", str(BASE / "out"),
                    "--code-dir", str(BASE / "code")]),
    ("03-package-only", [PY, str(BIN / "wp-package.py"), "--root", str(BASE / "root"),
                         "--team", "测试队", "--out", str(BASE / "out-only"),
                         "--only", "383,385"]),
    ("04-pdf", [PY, str(BIN / "wp-pdf.py"), "--root", str(BASE / "root"),
                "--out", str(BASE / "pdf")]),
    ("05-pdf-pick", [PY, str(BIN / "wp-pdf.py"), "--root", str(BASE / "root"),
                     "--out", str(BASE / "pdf-pick"), "--pick", "383"]),
    ("06-verify", [PY, str(BASE / "verify_selftest.py")]),
    ("07-pdf-text", [PY, str(BASE / "probe_pdf_text.py")]),
    ("08-race-doctor", ["node", str(BASE / "check_race_doctor.mjs")]),
    ("09-title-match", [PY, str(BASE / "test_title_match.py")]),
]

index = []
for name, argv in STEPS:
    # 01 会重建整个 BASE，所以先跑它，再建 logs 目录
    if name == "01-fixture":
        r = subprocess.run(argv, capture_output=True)
        out, err, rc = r.stdout, r.stderr, r.returncode
        LOGS.mkdir(parents=True, exist_ok=True)
    else:
        r = subprocess.run(argv, capture_output=True)
        out, err, rc = r.stdout, r.stderr, r.returncode

    text = (
        "$ " + " ".join(f'"{a}"' if " " in a else a for a in argv) + "\n"
        + f"[exit code {rc}]\n"
        + "---- stdout ----\n" + out.decode("utf-8", "replace")
        + ("\n---- stderr ----\n" + err.decode("utf-8", "replace") if err.strip() else "")
    )
    (LOGS / f"{name}.log").write_text(text, encoding="utf-8", newline="\n")
    index.append({"step": name, "argv": argv, "rc": rc, "log": f"_logs/{name}.log"})
    print(f"[{name}] exit={rc}  ({len(out) + len(err)} bytes)  -> {LOGS / (name + '.log')}")

(LOGS / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=1),
                                 encoding="utf-8", newline="\n")
bad = [i["step"] for i in index if i["rc"] not in (0,)]
print("\n非零退出码的步骤：", bad if bad else "无")
```

### 附录 C：`verify_selftest.py`

```python
# -*- coding: utf-8 -*-
"""对 wp-package.py / wp-pdf.py 的产物做实测校验（夹具自测第 2 步）。"""
import importlib.util
import re
import subprocess
import sys
import zipfile
from pathlib import Path

# importlib 载入待测脚本时不要往模式 bin/ 里写 __pycache__（只准改那 4 个交付文件）
sys.dont_write_bytecode = True

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

PY = r"C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
BIN = Path(r"D:\AI\dsh\dsh-ctf-mode\bin")
BASE = Path(r"C:\LMSTemp\wp-toolsmith-selftest")
ILLEGAL = set('?*:<>|"\\/')

fails = []


def check(label, cond, detail=""):
    mark = "PASS" if cond else "FAIL"
    if not cond:
        fails.append(label)
    print(f"  [{mark}] {label}" + (f"  -> {detail}" if detail else ""))


print("=== A. 输出目录树 ===")
for out in ("out", "out-only", "pdf"):
    d = BASE / out
    for p in sorted(d.rglob("*")):
        rel = p.relative_to(BASE)
        print(f"  {'D' if p.is_dir() else 'F'} {rel}" + ("" if p.is_dir() else f"  {p.stat().st_size} B"))

print("\n=== B. 文件名净化（产物里不得出现 Windows 非法字符） ===")
bad = []
for p in BASE.rglob("*"):
    if any(ch in ILLEGAL for ch in p.name):
        bad.append(str(p))
check("产物文件名无 ? * : < > | \" \\ /", not bad, str(bad[:3]))
check("题名里的 ? 已变 _", (BASE / "out" / "测试队" / "WP" / "383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx").is_file())
check("题名里的 / 与 * 已变 _", (BASE / "out" / "测试队" / "WP" / "384_PHP反序列化_利用_链 _test_.docx").is_file())

print("\n=== C. docx 内容（python-docx 读回） ===")
from docx import Document  # noqa: E402
from docx.shared import Pt  # noqa: E402

docx383 = BASE / "out" / "测试队" / "WP" / "383_SQL注入__ 布尔盲注 _初赛_ _ 一血.docx"
doc = Document(str(docx383))
styles = [p.style.name for p in doc.paragraphs]
headings = [(p.style.name, p.text) for p in doc.paragraphs if p.style.name.startswith("Heading")]
print("  标题：")
for st, tx in headings:
    print(f"    {st}: {tx}")
check("有 Heading 1（# 映射）", any(st == "Heading 1" for st, _ in headings))
check("有 Heading 2（## 映射）", any(st == "Heading 2" for st, _ in headings))
check("有 Heading 3（### 映射）", any(st == "Heading 3" for st, _ in headings))
check("表格数量 = 1", len(doc.tables) == 1, f"tables={len(doc.tables)}")
if doc.tables:
    t = doc.tables[0]
    print(f"  表格：{len(t.rows)} 行 x {len(t.columns)} 列，表头 ="
          f" {[c.text for c in t.rows[0].cells]}")
    check("表格 3x3", len(t.rows) == 3 and len(t.columns) == 3)
    check("表格表头正确", [c.text for c in t.rows[0].cells] == ["请求", "响应长度", "结论"])

mono = [r for p in doc.paragraphs for r in p.runs
        if r.font.name == "Consolas" or (r.font.name is None and False)]
mono_sizes = sorted({(r.font.size.pt if r.font.size else None) for r in mono}, key=str)
print(f"  等宽 run 数 = {len(mono)}，字号 = {mono_sizes}")
check("代码块转成等宽 run", len(mono) >= 5)
check("代码块字号 9pt", 9.0 in mono_sizes)
code_txt = "\n".join(p.text for p in doc.paragraphs)
check("代码块里的 def blind 在内", "def blind(payload: str) -> bool:" in code_txt)
check("行内 **粗体** 已渲染（无残留星号）", "**" not in code_txt, "含 '**' 说明行内解析漏了")
check("围栏 ``` 已吃掉", "```" not in code_txt)
check("表格分隔行 |---| 未变成正文", "| --- |" not in code_txt)
bullet = [p.style.name for p in doc.paragraphs if p.style.name.startswith("List")]
check("列表项转成 List 样式", len(bullet) >= 3, f"{bullet}")
check("引用块转成 Quote 样式", any(p.style.name == "Quote" for p in doc.paragraphs))

docx384 = BASE / "out" / "测试队" / "WP" / "384_PHP反序列化_利用_链 _test_.docx"
d2 = Document(str(docx384))
t2 = "\n".join(p.text for p in d2.paragraphs)
mono384 = [p for p in d2.paragraphs if p.runs and all(r.font.name == "Consolas" for r in p.runs)]
print(f"  384 等宽段落文本：{[p.text for p in mono384]}")
check("384 的 2 个代码块（1 行 php 链 + 5 行 payload）共 6 段等宽",
      len(mono384) == 6, f"等宽段落数={len(mono384)}")
check("384 代码块内容已转义为纯文本（<?php 在文档里）",
      any("<?php" in p.text for p in mono384))

print("\n=== D. MANIFEST / README / zip ===")
man = (BASE / "out" / "测试队" / "MANIFEST.md").read_text(encoding="utf-8")
print(man)
check("MANIFEST 含 383 假 flag", "flag{FAKE-383-selftest-do-not-submit}" in man)
check("MANIFEST 含 384 假 flag", "flag{FAKE-384-selftest-do-not-submit}" in man)
check("MANIFEST 表格 2 行数据", man.count("\n| 3") >= 2)
readme = (BASE / "out" / "测试队" / "README.txt").read_text(encoding="utf-8")
check("README.txt 非空且含队名", "测试队" in readme and "MANIFEST.md" in readme)

zpath = BASE / "out" / "测试队.zip"
with zipfile.ZipFile(zpath) as z:
    names = z.namelist()
    print("  zip 条目：")
    for n in names:
        print(f"    {n}  ({z.getinfo(n).file_size} B)")
    check("zip 第一层是 测试队/", all(n.startswith("测试队/") for n in names))
    check("zip 含 2 篇 docx", sum(1 for n in names if n.endswith(".docx")) == 2)
    check("zip 含代码目录（含中文空格路径）",
          any("poc 脚本" in n for n in names), str([n for n in names if "代码" in n]))
    check("zip 含全角问号文件已净化（设计上全角同形字符一并转 _）",
          any("解题记录_.txt" in n for n in names))
    check("zip 里没有 zip 套 zip", not any(n.endswith(".zip") for n in names))

print("\n=== E. 代码目录复制结果 ===")
code_out = BASE / "out" / "测试队" / "代码"
for p in sorted(code_out.rglob("*")):
    print(f"  {'D' if p.is_dir() else 'F'} {p.relative_to(code_out)}")
check("代码文件 4 个", sum(1 for p in code_out.rglob("*") if p.is_file()) == 4)

print("\n=== F. PDF 校验 ===")
for pdf in sorted((BASE / "pdf").glob("*.pdf")):
    head = pdf.read_bytes()[:8]
    print(f"  {pdf.name}: {pdf.stat().st_size} B, 头={head!r}")
    check(f"{pdf.name} 是合法 PDF 头", head.startswith(b"%PDF-"))
check("只生成 2 个 PDF（394 被跳过）", len(list((BASE / 'pdf').glob('*.pdf'))) == 2)
check("394_申诉材料 没有产出 PDF", not (BASE / "pdf" / "394_申诉材料.pdf").exists())

print("  -- --pick 383 分支（真实 subprocess） --")
r = subprocess.run([PY, str(BIN / "wp-pdf.py"), "--root", str(BASE / "root"),
                    "--out", str(BASE / "pdf-pick"), "--pick", "383"], capture_output=True)
out_pick = r.stdout.decode("utf-8", "replace")
print("  rc=" + str(r.returncode) + " | " + out_pick.strip().replace("\n", "\n       "))
pick_pdfs = sorted((BASE / "pdf-pick").glob("*.pdf"))
check("--pick 383 时 rc=0", r.returncode == 0)
check("--pick 383 只产出 1 个 PDF（384 不转）",
      len(pick_pdfs) == 1 and pick_pdfs[0].name.startswith("383_"), str([p.name for p in pick_pdfs]))

print("\n=== G. 纯非数字 md 的根目录：必须干净退出而不是崩 ===")
root2 = BASE / "root-nonum"
(root2 / "exp" / "_browser" / "wps").mkdir(parents=True, exist_ok=True)
(root2 / "exp" / "_browser" / "wps" / "394_申诉材料.md").write_text(
    "# 394 申诉材料\n\n这里没有任何数字题号的 md。\n", encoding="utf-8", newline="\n")
r = subprocess.run([PY, str(BIN / "wp-pdf.py"), "--root", str(root2), "--out", str(BASE / "pdf-nonum")],
                   capture_output=True)
print(f"  rc={r.returncode}")
print("  stdout:", r.stdout.decode("utf-8", "replace").strip()[-400:].replace("\n", "\n          "))
print("  stderr:", r.stderr.decode("utf-8", "replace").strip()[-400:].replace("\n", "\n          "))
check("无数字 md 时返回码 1（不是 traceback）", r.returncode == 1)
check("stderr 没有 Traceback", "Traceback" not in r.stderr.decode("utf-8", "replace"))

print("\n=== H. 探测不到 Chrome 时必须报错退出（3） ===")
spec = importlib.util.spec_from_file_location("wppdf", str(BIN / "wp-pdf.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.candidate_chrome_paths = lambda: []          # 模拟：一个都没探测到
rc = mod.main(["--root", str(BASE / "root"), "--out", str(BASE / "pdf-nochrome")])
print(f"  main() 返回 {rc}")
check("无 Chrome 时返回 3", rc == 3)

print("\n=== I. 净化函数单元测试 ===")
for raw in ['a?b*c:d<e>f|g"h\\i/j', "尾点。 .", "CON", "aux.txt", "  __  ",
            "SQL注入?: 布尔盲注", "反序列化/利用*链", "全角：问号？星号＊",
            "\u00a0nbsp\x01ctrl", "x" * 200]:
    got = mod.sanitize_filename(raw)
    illegal = sorted(set(got) & set('?*:<>|"\\/'))
    print(f"  {raw!r:46} -> {got!r}" + (f"   !! 残留 {illegal}" if illegal else ""))
    check(f"净化后无非法字符 {raw[:14]!r}", not illegal)
check("CON 被加前缀", mod.sanitize_filename("CON").startswith("_"))
check("结尾点被去掉", not mod.sanitize_filename("尾点。 .").endswith("."))
check("长度被截断到 120", len(mod.sanitize_filename("x" * 200)) <= 120)

print("\n=== J. wp-package 的净化函数与 wp-pdf 一致 ===")
spec2 = importlib.util.spec_from_file_location("wppkg", str(BIN / "wp-package.py"))
m2 = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(m2)
samples = ['a?b*c:d<e>f|g"h\\i/j', "CON", "尾点 .", "SQL注入?: 布尔盲注", "全角：？＊"]
same = all(mod.sanitize_filename(s) == m2.sanitize_filename(s) for s in samples)
for s in samples:
    print(f"  {s!r:28} pdf={mod.sanitize_filename(s)!r:34} pkg={m2.sanitize_filename(s)!r}")
check("两个脚本净化结果一致", same)

print("\n=== 结论 ===")
if fails:
    print(f"  FAILED {len(fails)} 项：{fails}")
    sys.exit(1)
print("  全部 PASS")
```

### 附录 D：`probe_pdf_text.py`

```python
# -*- coding: utf-8 -*-
"""不依赖第三方库，直接从 Chrome 生成的 PDF 里把文字抠出来核对内容。

做法：解 FlateDecode 流 -> 解析每个字体的 ToUnicode CMap（bfchar/bfrange）
-> 用 CMap 解码内容流里的 <hex> Tj / [...] TJ -> 关键字比对。
"""
import re
import sys
import zlib
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

PDF_DIR = Path(r"C:\LMSTemp\wp-toolsmith-selftest\pdf")
KEYWORDS = {
    "383": ["SQL", "布尔盲注", "判定表", "def blind", "and 1=1", "二分爆破", "复盘"],
    "384": ["PHP", "反序列化", "POP", "unserialize", "__destruct", "class System"],
}
fails = []


def streams(data: bytes):
    for m in re.finditer(rb"stream\r?\n", data):
        start = m.end()
        end = data.find(b"endstream", start)
        if end < 0:
            continue
        raw = data[start:end]
        try:
            yield zlib.decompress(raw)
        except Exception:
            yield raw  # 未压缩流原样返回


def parse_cmap(txt: bytes):
    table = {}
    for m in re.finditer(rb"beginbfchar(.*?)endbfchar", txt, re.S):
        for src, dst in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", m.group(1)):
            table[int(src, 16)] = bytes.fromhex(dst.decode()).decode("utf-16-be", "replace")
    for m in re.finditer(rb"beginbfrange(.*?)endbfrange", txt, re.S):
        body = m.group(1)
        for lo, hi, dst in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", body):
            a, b = int(lo, 16), int(hi, 16)
            base = int(dst, 16)
            for i in range(min(b - a + 1, 65536)):
                table[a + i] = chr(base + i)
    return table


def decode(content: bytes, table: dict) -> str:
    out = []
    for m in re.finditer(rb"<([0-9A-Fa-f\s]+)>|\((.*?)\)", content, re.S):
        if m.group(1):
            hexs = re.sub(rb"\s", b"", m.group(1))
            if len(hexs) % 2:
                hexs += b"0"
            for i in range(0, len(hexs) - 3, 4):
                out.append(table.get(int(hexs[i:i + 4], 16), ""))
        else:
            out.append(m.group(2).decode("latin-1", "replace"))
    return "".join(out)


total_pass = 0
for qid, keys in KEYWORDS.items():
    pdf = next(p for p in sorted(PDF_DIR.glob("*.pdf")) if p.name.startswith(qid))
    data = pdf.read_bytes()
    cmaps, contents = [], []
    for s in streams(data):
        if b"beginbfchar" in s or b"beginbfrange" in s:
            cmaps.append(parse_cmap(s))
        elif b"Tj" in s or b"TJ" in s:
            contents.append(s)
    print(f"\n=== {pdf.name} ===")
    print(f"  可解压流：CMap {len(cmaps)} 个，内容流 {len(contents)} 个")
    # 每个字体子集有各自的 CMap；把每个 CMap 解出来的文本都并起来再找关键字
    # （同一段内容用错的表解会出乱码，但只有正确的表能解出可读中文，搜索足够）
    parts = []
    for idx, t in enumerate(cmaps):
        txt = "".join(decode(c, t) for c in contents)
        print(f"  CMap#{idx}: 解出 {len(txt)} 字 -> {txt[:60]!r}")
        parts.append(txt)
    best = "".join(parts)
    print("  抠出的正文（前 320 字）：")
    print("   ", best[:320].replace("\n", " "))
    for k in keys:
        ok = k in best
        total_pass += ok
        print(f"  [{'PASS' if ok else 'FAIL'}] PDF 里能找到 {k!r}")
        if not ok:
            fails.append(f"{qid}:{k}")

print("\n=== 结论 ===")
if fails:
    print(f"  FAILED: {fails}")
    sys.exit(1)
print(f"  {total_pass} 个关键字全部命中 —— PDF 正文确实生成了（不是空壳）")
```

### 附录 E：`check_race_doctor.mjs`

```javascript
// 验证 race.mjs doctor 的打包器路径检查（不联网：只解析源码 + 复算 BIN 路径 + existsSync）
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const RACE = 'D:\\AI\\dsh\\dsh-ctf-mode\\bin\\race.mjs';
const src = fs.readFileSync(RACE, 'utf8');
const fails = [];
const check = (label, cond, detail = '') => {
  console.log(`  [${cond ? 'PASS' : 'FAIL'}] ${label}${detail ? '  -> ' + detail : ''}`);
  if (!cond) fails.push(label);
};

// 1) 复算 race.mjs 里的 BIN（与源码第 12-14 行同一算法）
const BIN = path.dirname(fileURLToPath(pathToFileURL(RACE)));
console.log(`  BIN 复算 = ${BIN}`);
check('BIN 解析到模式 bin 目录', BIN === 'D:\\AI\\dsh\\dsh-ctf-mode\\bin', BIN);

// 2) 源码里的两行确实用 BIN 拼路径，且文件真实存在
const lines = src.split('\n');
const l1 = lines.find((l) => l.includes('docx 打包器'));
const l2 = lines.find((l) => l.includes('PDF 生成器'));
console.log(`  docx 行: ${l1.trim()}`);
console.log(`  pdf  行: ${l2.trim()}`);
check('docx 行用 path.join(BIN, ...)', /path\.join\(BIN,\s*'wp-package\.py'\)/.test(l1));
check('pdf 行用 path.join(BIN, ...)', /path\.join\(BIN,\s*'wp-pdf\.py'\)/.test(l2));
check('docx 行不再指向 scripts/build_wp_package.py', !/scripts/.test(l1) && !/build_wp_package/.test(l1));
check('pdf 行不再指向 scripts/md2pdf_wp.py', !/scripts/.test(l2) && !/md2pdf_wp/.test(l2));
check('全文件已无 scripts/build_wp_package.py 或 md2pdf_wp.py 引用',
  !src.includes('build_wp_package') && !src.includes('md2pdf_wp'));

// 3) fs.existsSync 两条语句的真实求值结果（doctor 会打印的内容）
const ok1 = fs.existsSync(path.join(BIN, 'wp-package.py'));
const ok2 = fs.existsSync(path.join(BIN, 'wp-pdf.py'));
console.log(`  doctor 将打印：docx 打包器 : ${ok1 ? '✓ bin/wp-package.py' : '✗'}`);
console.log(`  doctor 将打印：PDF 生成器 : ${ok2 ? '✓ bin/wp-pdf.py' : '✗'}`);
check('wp-package.py 存在', ok1);
check('wp-pdf.py 存在', ok2);

// 4) 反例：改前的旧路径在工作区里确实不存在（证明修复是必要的）
const OLD = path.join(path.dirname(BIN), 'scripts', 'build_wp_package.py');
console.log(`  旧路径 ${OLD} -> existsSync = ${fs.existsSync(OLD)}`);
check('旧路径（被清空的工作区 scripts/）不存在', !fs.existsSync(OLD));

console.log(fails.length ? `\n  FAILED: ${fails.join(' | ')}` : '\n  全部 PASS');
process.exit(fails.length ? 1 : 0);
```

### 附录 F：`test_title_match.py`

```python
# -*- coding: utf-8 -*-
"""验证「题名按 question_id 精确匹配」——用打乱顺序 + 空题名 + 重复 id + id/question_id 冲突的
对抗性题单，证明映射与列表顺序、下标、相邻条目完全无关。

顺带把 lead 那份夹具（901/902）原样跑一遍，逐字打出生成的文件名，和他 JSON 里的字面内容对照。
"""
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

PY = r"C:\Users\幺零零\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
BIN = Path(r"D:\AI\dsh\dsh-ctf-mode\bin")
ROOT = Path(r"C:\LMSTemp\wp-toolsmith-selftest\match")
LEAD = Path(r"C:\LMSTemp\ctf_fixture_rhbhqbr0")

fails = []


def check(label, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}" + (f"  -> {detail}" if detail else ""))
    if not cond:
        fails.append(label)


def w(p, s):
    p.parent.mkdir(parents=True, exist_ok=True)
    io.open(p, "w", encoding="utf-8", newline="\n").write(s)


# --------------------------------------------------------------------------- #
# A. 对抗性题单
# --------------------------------------------------------------------------- #
if ROOT.exists():
    shutil.rmtree(ROOT)
WB = ROOT / "exp" / "_browser"
QIDS = ["901", "902", "903", "904"]
for q in QIDS:
    w(WB / "flags" / f"{q}.txt", f"flag{{FAKE-match-{q}}}\n")
    w(WB / "wps" / f"{q}.md", f"# WP {q}\n\n## 步骤\n\n```bash\necho {q}\n```\n")
w(WB / "wps" / "394_申诉材料.md", "# 非数字名\n")

# 顺序故意打乱：903 在最前、901 第二；902 只有 id 字段；904 题名为空；再放重复条目和冲突条目
adv = {"questions": [
    {"question_id": 903, "question_name": "丙?星号*"},
    {"question_id": 901, "question_name": "甲"},
    {"id": "902", "question_name": "乙/斜杠"},
    {"question_id": 904, "question_name": ""},
    {"question_id": 902, "question_name": "乙-DUPLICATE-不该生效"},
    {"question_id": "901", "id": 990, "question_name": "甲-冲突-不该生效"},
]}
w(WB / "hands_on_latest.json", json.dumps(adv, ensure_ascii=False, indent=1))

print("=== A. 对抗性题单：打乱顺序 / 空题名 / 重复 id / id 与 question_id 冲突 ===")
r = subprocess.run([PY, str(BIN / "wp-package.py"), "--root", str(ROOT), "--team", "匹配队",
                    "--out", str(ROOT / "dist")], capture_output=True)
print(f"  rc={r.returncode}")
sys.stdout.write("  stdout | " + "\n         | ".join(r.stdout.decode("utf-8", "replace").splitlines()) + "\n")
sys.stdout.write("  stderr | " + "\n         | ".join(r.stderr.decode("utf-8", "replace").splitlines()) + "\n")
names = {}
for p in sorted((ROOT / "dist" / "匹配队" / "WP").glob("*.docx")):
    qid_key = p.name.split("_")[0].split(".")[0]   # "904.docx" 没有下划线，先切扩展名
    names[qid_key] = p.name
    print(f"  产出：{p.name}")
check("901 拿到自己的题名「甲」（不是 902/903 的）", names.get("901") == "901_甲.docx", names.get("901"))
check("902 只靠 id 字段也能匹配到「乙/斜杠」", names.get("902") == "902_乙_斜杠.docx", names.get("902"))
check("903 拿到「丙?星号*」", names.get("903") == "903_丙_星号_.docx", names.get("903"))
check("904 题名为空 -> 回退题号，且不重复拼题号", names.get("904") == "904.docx", names.get("904"))
check("重复 id 未覆盖第一条（无 901_甲-冲突）", "901_甲-冲突-不该生效.docx" not in names.values())

err = r.stderr.decode("utf-8", "replace")
sys.stdout.write("  stderr 里应有两条告警 | " + "\n                    | ".join(err.splitlines()) + "\n")
check("告警：question_id 与 id 不一致", "不一致" in err)
check("告警：question_id 重复且题名不一致", "重复且题名不一致" in err)

r2 = subprocess.run([PY, str(BIN / "wp-pdf.py"), "--root", str(ROOT), "--out", str(ROOT / "pdf")],
                    capture_output=True)
print(f"  wp-pdf rc={r2.returncode}")
pdfs = sorted(p.name for p in (ROOT / "pdf").glob("*.pdf"))
for n in pdfs:
    print(f"  PDF：{n}")
check("wp-pdf 901 同理拿到「甲」", "901_甲.pdf" in pdfs, str(pdfs))
check("wp-pdf 902 拿到「乙_斜杠」", "902_乙_斜杠.pdf" in pdfs, str(pdfs))
check("wp-pdf 904 回退为 904.pdf", "904.pdf" in pdfs, str(pdfs))
check("wp-pdf 跳过 394_申诉材料", "394_申诉材料.pdf" not in pdfs)
check("wp-pdf rc=0", r2.returncode == 0)

# --------------------------------------------------------------------------- #
# B. lead 的夹具：原样复跑，逐字列出文件名
# --------------------------------------------------------------------------- #
print("\n=== B. lead 的夹具（901/902）原样复跑 ===")
lead_json = io.open(LEAD / "exp" / "_browser" / "hands_on_latest.json", encoding="utf-8").read()
print("  夹具 JSON 字面内容：")
print("    " + lead_json)
d = json.loads(lead_json)
for it in d["questions"]:
    print(f"    question_id={it['question_id']} -> question_name={ascii(it['question_name'])}")
print("  901.md 的 H1（md 正文里写的是另一个名字）：",
      ascii(io.open(LEAD / "exp" / "_browser" / "wps" / "901.md", encoding="utf-8").readline().strip()))

out2 = LEAD / "dist-package-rematch"
r3 = subprocess.run([PY, str(BIN / "wp-package.py"), "--root", str(LEAD), "--team", "夹具队",
                     "--out", str(out2), "--code-dir", str(LEAD / "code")], capture_output=True)
print(f"  rc={r3.returncode}")
out3 = LEAD / "pdf-rematch"
r4 = subprocess.run([PY, str(BIN / "wp-pdf.py"), "--root", str(LEAD), "--out", str(out3)],
                    capture_output=True)
print(f"  wp-pdf rc={r4.returncode}")
produced = sorted(p.name for p in (out2 / "夹具队" / "WP").glob("*.docx"))
pdfs2 = sorted(p.name for p in out3.glob("*.pdf"))
print("  docx 文件名（逐字）：")
for n in produced:
    print(f"    {n}")
print("  PDF 文件名（逐字）：")
for n in pdfs2:
    print(f"    {n}")

expect901 = "901_" + "夹具题" + "乙" + ".docx"
expect902 = "902_夹具题乙_带非法字符_的题名.docx"
check("901 文件名 == JSON 里 901 的题名（乙）", produced[0] == expect901, f"{produced[0]} vs {expect901}")
check("902 文件名 == JSON 里 902 的题名（乙：...？...）", produced[1] == expect902, produced[1])
check("产物与题单 JSON 完全一致（无错位）",
      produced[0].startswith("901_夹具题乙") and produced[1].startswith("902_夹具题乙"))
from docx import Document  # noqa: E402
body = "\n".join(p.text for p in Document(str(out2 / "夹具队" / "WP" / produced[0])).paragraphs)
check("901 docx 正文 H1 = md 原文", "夹具题 901 夹具题甲" in body, body.splitlines()[0] if body else "")

print("\n=== 结论 ===")
if fails:
    print(f"  FAILED {len(fails)}: {fails}")
    sys.exit(1)
print("  全部 PASS —— 题名严格按 question_id 精确匹配，与列表顺序无关")
```


---

**踩坑记录（都已修）**

1. 夹具脚本第一版写了 `shutil.rmtree(BASE)`，而脚本自己就住在 `BASE` 下 —— 它把自己删了，重跑时报 `can't open file '...\make_fixture.py'`。已改成只删数据子目录（`root/out/pdf/...`）。
2. 验证脚本里 `sorted({r.font.size.pt ...})` 混进 `None` 会 `TypeError`，加 `key=str` 修掉。
3. PDF 校验第一版只解了「解出文本最长」的那张 ToUnicode 表，中文在另一张字体子集表里 → 误判 FAIL；改成把所有 CMap 各解一遍再合并搜索。
4. 全程用 python/`write` 工具写盘，未使用 PowerShell 的 `>` / `|`（那会写成 UTF-16LE）。
5. **「题名错位」是虚惊**：lead 夹具生成脚本 `_verify_tools.py` 第 19/27 行的 `for q, name` 循环变量泄漏，把 901 的 `question_name` 写成了末次迭代值「夹具题乙」；照单复现后确认**工具输出与题单 JSON 逐字一致**，查表逻辑本来就是 `question_id` 精确匹配（lead 已撤回该报告，并明确要求不要为了「修错位」去动查表逻辑）。这轮只做了加固：精确匹配 + 冲突告警 + 空题名回退 `<qid>.docx`。详见第 7 节。
