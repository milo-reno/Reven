<!-- 来源：https://ghproxy.net/https://raw.githubusercontent.com/L3AK-TEAM/L3akCTF-2025-public/main/rev/alpha/solution/README.md ｜ 抓取：2026-10-13 17:54 ｜ 发布：unknown -->
# Solution

> 赛事：2025L3akCTF ｜ 方向：reverse ｜ 原文：https://ghproxy.net/https://raw.githubusercontent.com/L3AK-TEAM/L3akCTF-2025-public/main/rev/alpha/solution/README.md
> 发布日期：**未能从页面识别（unknown）** ｜ 抓取日期：2026-10-13
> 用途：本机离线查阅（`kb search --kind ctfwp`）。**版权归原作者**，不外发、不再分发。

# Solution

See `solve.py` for the solution script. Flag must satisfy this system:

```c
ops_mul(ops_xor(ops_or(x[13], x[12]), x[0]), x[9]) == 4902;
ops_xor(ops_sub(ops_or(x[14], x[10]), x[22]), x[20]) == -64;
ops_sub(ops_sub(ops_xor(x[7], x[10]), x[12]), x[2]) == -71;
ops_mul(ops_and(ops_xor(x[20], x[7]), x[16]), x[11]) == 8930;
ops_mul(ops_xor(ops_mul(x[1], x[8]), x[15]), x[7]) == 278822;
ops_or(ops_xor(ops_xor(x[22], x[1]), x[8]), x[20]) == 115;
ops_xor(ops_add(ops_or(x[18], x[20]), x[11]), x[1]) == 229;
ops_and(ops_mul(ops_mul(x[13], x[0]), x[4]), x[21]) == 80;
ops_xor(ops_xor(ops_add(x[4], x[12]), x[6]), x[22]) == 140;
ops_and(ops_and(ops_sub(x[17], x[19]), x[3]), x[6]) == 0;
ops_mul(ops_add(ops_xor(x[3], x[2]), x[18]), x[5]) == 6560;
ops_add(ops_and(ops_mul(x[18], x[0]), x[6]), x[14]) == 64;
ops_and(ops_or(ops_and(x[2], x[2]), x[4]), x[5]) == 82;
ops_sub(ops_mul(ops_xor(x[0], x[9]), x[12]), x[15]) == 1996;
ops_xor(ops_add(ops_mul(x[17], x[12]), x[21]), x[11]) == 8692;
ops_xor(ops_add(ops_and(x[22], x[12]), x[22]), x[17]) == 173;
ops_mul(ops_and(ops_xor(x[23], x[16]), x[23]), x[17]) == 105;
ops_sub(ops_and(ops_sub(x[2], x[0]), x[1]), x[21]) == -65;
ops_mul(ops_xor(ops_mul(x[14], x[22]), x[0]), x[2]) == 475020;
ops_sub(ops_mul(ops_sub(x[4], x[15]), x[18]), x[20]) == 859;
ops_mul(ops_mul(ops_sub(x[1], x[8]), x[5]), x[1]) == 12546;
ops_sub(ops_add(ops_sub(x[14], x[16]), x[3]), x[6]) == -38;
ops_and(ops_and(ops_xor(x[23], x[21]), x[21]), x[11]) == 2;
ops_sub(ops_add(ops_and(x[23], x[13]), x[19]), x[6]) == 99;
ops_xor(ops_xor(ops_add(x[11], x[23]), x[16]), x[4]) == 217;
ops_add(ops_xor(ops_mul(x[13], x[13]), x[3]), x[8]) == 13666;
ops_or(ops_xor(ops_and(x[21], x[15]), x[1]), x[8]) == 113;
ops_xor(ops_sub(ops_and(x[14], x[15]), x[2]), x[11]) == -96;
```

