<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/sigpwny/UIUCTF-2025-Public/main/challenges/misc/nocaml/SOLUTION.md ｜ 抓取：2026-10-13 17:55 ｜ 发布：unknown -->
# nocaml Solution

> 赛事：2025UIUCTF ｜ 方向：misc ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/sigpwny/UIUCTF-2025-Public/main/challenges/misc/nocaml/SOLUTION.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# nocaml Solution

## Challenge Overview
The challenge provides an OCaml REPL that restricts access to the standard library. The goal is to read the flag from `flag.txt` despite not having access to standard file I/O functions.

## Solution
The key insight is that OCaml allows binding to external C functions using the `external` keyword. Even though the standard library is restricted, we can still declare and use external functions that are built into the OCaml runtime.

The OCaml runtime provides a function `caml_sys_system_command` that executes shell commands. We can bind to this function and use it to read the flag.

### Exploit Code
```ocaml
external command : string -> int = "caml_sys_system_command";;
let _ = command "cat flag.txt"
```

