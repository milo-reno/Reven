<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/Nautilus-Institute/quals-2025/main/tiniii/README.md ｜ 抓取：2026-10-13 17:54 ｜ 发布：unknown -->
# tiniii

> 赛事：2025DEFCONQuals ｜ 方向：pwn ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/Nautilus-Institute/quals-2025/main/tiniii/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# tiniii

## Challenge type

Reversing

## Challenge description

```
Help! A cat ate all the functions in this program!
```

## Difficulty level

Easy (but annoying)

## What's going on?

We put each instruction into its own function.
Sometimes we are naughty and wrap multiple functions together.
Just gotta clean up the binary and get the flag!

This challenge is inspired by "Stamp Combinations" in ICPC North American Qualifier 2021.

## Building the challenge

Just run `make` inside `src`.
`gen_incl.py` will generate `selections.bin`, which is the intended answer for getting the flag.

