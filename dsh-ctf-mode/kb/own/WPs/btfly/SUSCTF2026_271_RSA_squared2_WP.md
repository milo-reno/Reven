# [SUSCTF@2026 271] RSA_squared2 — Writeup

## 题目与已知条件

- **题号 / 名称 / 分类 / 难度 / 分值**：271 RSA_squared2 / Crypto·Medium / 600
- **赛事**：SUSCTF@2026 正赛（平台 `ctf.seusus.com`，`game_id=9`）；队伍 Lucifer / team 239
- **出题人**：illunight（题面尾注）
- **授权目标 / 附件**：
  - `exp/seusus-ctf/chal/9/271-RSA_squared_2/chall.py`（Python，114 行 / 3814 B），SHA-256 `b739b238627cd5e54a785dcdc6d0e37ed8f2bfe86abc0f88de2a43b0e31c42db`
  - `exp/seusus-ctf/chal/9/271-RSA_squared_2/题面.md`（115 B），SHA-256 `666a416fe84bdbd95f80b6ee667aaa83c95d16ce19d934ef8547daf6a1f928dd`
  - 工作区内的附件副本 `exp/seusus-ctf/271-RSA_squared_2/chall_orig.py` 与 `chall.py` **sha256 相同**（本次复核实测 `same: True`）⇒ 后续本地复刻用的源码就是真附件。
- **题面原文**（逐字）：
  > # [271] RSA squared 2  (Crypto/Medium) 600分
  >
  > 新生赛的两个 RSA 搬来了救兵。
  >
  > 出题人：illunight
- **服务形态**（源码 `chall.py:88-110`，菜单四选一）：

  | 选项 | 行为 |
  |---|---|
  | `1. Become one of participants` | 调 `get_participant(dealer)`；**每进程仅一次**（`used` 置真，再选只打印 `Only once!`） |
  | `2. Get ciphertext` | 打印 `n = dealer.n`（1024bit）与 `ciphertext = pow(bytes_to_long(FLAG), 65537, n)` |
  | `3. Encrypt your message` | 任意明文加密 oracle（同一个 `n`、`e = 65537`） |
  | `4. Exit` | 退出 |

- **出旗路径**：`Dealer` 是 `RSA.generate(1024, e=65537)`；份额 `Participant(i, n, e, (p + a·i) % M, (q + b·i) % M)`（`M = 2^1024 + 643`，`i = 1..4` ↔ A..D），`recover_factors`（`chall.py:24-30`）用**两个**份额插值消掉 `a/b`：

  ```
  p = (y·P_x − x·P_y)·inv(y−x) mod M ,   q 同理
  ```
  ⇒ 拿到 `(p, q)` 即可 `d = inverse(65537, lcm(p−1, q−1))` 解开 `ciphertext`。
- **`get_participant` 面**（`chall.py:63-85`）：新建 `RSA.generate(4096, e=3)`（`d` 未知、4096bit 的 N **不打算分解**）；打印 4 个互异 `offset_A..D`；读我方自选的 `v`（`0 ≤ v < N`）；随后 LCG 掩码：

  ```
  lcg_secret = (v + choice(offsets)) % N
  for i, ch in enumerate("ABCD"):
      payload = f"index = {i+1}\np_share = {P_i}\nq_share = {Q_i}\n".encode()
      root = pow((v - offsets[i]) % N, key.d, N)          # root^3 ≡ v - offsets[i] (mod N)
      lcg_secret = (root * lcg_secret + choice(offsets)) % N
      print(f"data_{ch} = {bytes_to_long(payload) + lcg_secret}")   # ← 不加模！
      print(f"sha256(payload) = {sha256(payload).hexdigest()}")
  ```
- **Flag 格式要求**：小写前缀 `susctf{...}`，内容大小写敏感；本次真值 41 字节（字节级核验见「结果及验证方法」）。
- **真目标**：容器 `127.0.0.1:29799`（经 `wsrx-lite.mjs` WebSocket 隧道暴露；**隧道已关闭、容器槽位已归还**，故下述真机数据以落盘 transcript 为唯一凭据）。

## 关键事实（初始盘点）

- 连接后发 `2` → 回显 `n = 140960750422571188951930630883753285560067211635463662155468384567640484719312253697782308670784932326076939394015058409205300177947069687654359890995616778541102277438093911551055458426432099052199642101811895250829430310208590825740844635921674206614223367272540052668598735859901067540168506464282243665909`（1024 bit）与 `ciphertext = 51478609248760135178867244409197665673370054090244835869775577527116985173963699006763033016007918731507259379973794334009286087973537243497397745306094905274354550557045703655961562028752308360768344124461031206875537151224197107277665829031362307352480434805216719180288250184955613656212655250041005980986` ⇒ 与 `chall.py:90,103-104` 对齐：该 `ciphertext` 就是 flag 的 RSA 密文 ⇒ **出旗 ⟺ 拿到 `(p, q)`**。
- 再发 `1` → 回显 `N = 762584291800610096964541171791814814238134097942695477907309910562349036312548183695747138820166602468691159716217023380230077921102198753979665835966872830663414996549384478395778543062663814876748619766707039398296192062747798423911559548065924097264123731119630888145972283075309769149682664784748866311784153488850002962266851665379475191629882314585540980421188454176570000118386215539065362868902860921376270091594576368504797166987607506442039896512714107418604471563505505364602166391465343786058405122122457389785670746685299227660914338013448134585909820537715503142587626253492282336379763651861363589751473353848020825200961770298677250491420396376149751077251931728843646369568094886289622553273585020634999144202458321743429784933701607743596977180842065066928247001788702910719478045678219960049808504057972000942013074539168279055787762640480558160866989495856713050968614268091497917632634504698109087838755394037611622738379750264211560421691608523157221772737072636618456093461369172207807923331079579232654293772210993415784004355992008227076054601991465492999274709156526270498657808005210070198871963660436940716526472563272113257337465222224348328607176807714689304526259084874344832884398241894968881465681121`（4096 bit）、`E = 3`、`offset_A..D` 四行 ⇒ 攻击面在 `get_participant`，`d` 未知但 **`E = 3` 会让立方根在我们选定的输入上可预测**（见下条）。
- 真回显算术复核（本次复核实测）：`(v − offset_B) mod N == 25³ = 15625 → True`，且 `v != offset_B` ⇒ 「选 v 把某一轮 root 钉成已知常量」这条自由度在真数据上确实成立；`N` 为奇、`gcd(25, N) = 1`、4 个 offset 互异。
- `data_A` / `data_B` 各 **5191 bit**，而 `N` 只有 **4096 bit**（`data_A > N → True`）⇒ 掩码**未取模**，每次泄漏 payload 高 ≈ **1095 bit**；同时服务端连 `sha256(payload)` 一起给 ⇒ 哈希是**唯一性判据**（见假设表 4 与死路）。
- payload 是固定版式的纯 ASCII（`index = i\np_share = <kP 位十进制>\nq_share = <kQ 位十进制>\n`，实测 648–651 B，**末字节恒为 `\n` = 0x0a = 10**）⇒ 逐字节进位 DFS 的每个位置都有确定的允许字节集合。
- 菜单 `1` 每进程仅一次（源码 `Only once!`），而 `Dealer` 每连接新建（`271-NOTES.md` §1 / `ds/README_evidence.md` 记「实测跨连接 `n` 不同」）⇒ **取数必须在同一连接内一次做完**（先 `2` 拿 n/ciphertext，再 `1` 拿 N/offsets/v）。
- 服务端共打印 4 行 `sha256(payload)`，真机 A/B 两行为 `99490f2d9e9560e59c0fe6904959742d86a32097ad8f36a949de892de02a93c0` / `6363ed8a199659326249d8e5e0103d89de5459f172e67600a376ccb1655f24a8` ⇒ 可做**收尸判据**，但不能当搜索判据。

## 关键假设（可证伪）

| # | 假设 | 验证方式 | 结论 |
|---|---|---|---|
| 1 | 「已知一个 root + payload 固定版式」足以用逐字节进位 DFS **唯一**还原两份 payload | 真机 transcript 跑冻结实现，用服务端 4 行 sha256 逐字判等；再用 `diag_t.py t281` 量真/假命题各自的代价 | ✅ **证实**：真机 `[+] recovered payload_A & payload_B (tier=1 c2=offset wrap_k=18 shape_A=(309,308) shape_B=(308,309); 10 hypotheses, 3439 DFS nodes)` 且 `sha256(payload_A/B) match service output : True`；T=281 诊断 `TRUE hypothesis: sols=1 nodes=654 capped=False time=0.17s truth_found=True sha_matches=1`、错命题 `avg nodes=0.4 worst=1` |
| 2 | 乘数 `T` 随便取都行（只要能算 `T³`） | 先算 10 个像 `T·d mod 256`（d = 0..9）的**最小间隔**，再用 `robust_test.py` 本地连跑对照 | ❌ **证伪**：`T=51` 最小间隔 1 ⇒ 每位 2 叉 ⇒ `T=51 ok=False time=334.01s`（爆炸失败）；`T=25 / 77 / 179` 间隔 25 ⇒ `ok=True time=0.02s` |
| 3 | 只还原一份 payload（一个 share）就够出旗 | 按 `chall.py:24-30` 数未知量：`P_A = (p + a) mod M`、`Q_A = (q + b) mod M` 两条方程含 `p,q,a,b` 四个未知（p,q 各 512 bit；a,b 各 1024 bit），额外约束只有 `p·q = n` | ❌ **证伪**：欠定；`recover_factors` 结构上就需要**两个** index ⇒ 必须还原 index 1 与 2 两份 payload |
| 4 | ≈1095 bit 的高位泄漏 > p 的 512 bit，可跑 Coppersmith/HNP 恢复 p | 比较「窗口宽度 vs 未知量宽度」：`P_2..P_4` 各泄漏 ~117 位十进制（≈385 bit）⇒ 窗口 `10^192 ≈ 2^638`，而 p 只有 `2^512` | ❌ **证伪**：窗口比未知量宽 2^126 倍 ⇒ 约束几乎必然成立、后验不变、**0 bit 信息**；旁证：`T=1/3/5` 的差值型关系伪解 7.6×10⁴ 量级，关系本身不唯一 |
| 5 | 同时让两个 root 已知，可把 LCG 递推彻底化简 | 把条件写成同余式看它等价于什么：需 `r_i³ − r_j³ ≡ o_j − o_i (mod N)`；已知一个根求另一个 = 在 `Z_N` 内开立方 | ❌ **证伪**：等价于**分解 4096 bit 的 N**；故一次连接只能让 1 个 root 已知 |

## 实际步骤与命令

### 1. 对齐附件、确认缺口

```python
# 附件副本与真附件逐字一致（本次复核实测）
import hashlib
for p in (r"exp/seusus-ctf/chal/9/271-RSA_squared_2/chall.py",
          r"exp/seusus-ctf/271-RSA_squared_2/chall_orig.py"):
    print(hashlib.sha256(open(p, "rb").read()).hexdigest())
```

观察：两个路径输出同一 `b739b238…31c42db` ⇒ 本地复刻所依据的源码就是真附件；随之确定三件事：`Dealer` 每连接新建、`1` 每进程仅一次、`recover_factors` 要两份份额。

### 2. 本地复现器自检「v = offset_B + T³ ⇒ root_B = T」

```bash
python my_chall.py 281 v1
```

观察：`genv1.log` 逐字 `[my_chall] c2_true in offsets? True` 与 `[my_chall] root_B == T ? True` ⇒ 复现器内部按 `chall.py` 逐字算 root，`v = (offset_B + T³) mod N` 确实把 B 步乘数钉成**已知的 T**（这是全题支点，先在本地锁定再上真机）。

### 3. 在本地随机实例上跑通求解器（T = 281 / T = 25）

```bash
python solver271.py --transcript trans_v1.txt --T 281
python solver271.py --transcript trans_w1.txt --T 25
```

观察：`solve_v1.log` 逐字 `[+] payloads recovered: c2=offset#3 k=115 shapeA=(309, 308) shapeB=(308, 308) hyps=129 nodes=6995 0.0s` → `[+] p*q == n == the service modulus ; FLAG = b'susctf{local_replica_flag_271}'`；`solve_w1.log` 为 `c2=offset#1 k=22 … hyps=21 nodes=6797 0.0s` ⇒ 两个参数都可用，T=25 假设更少。

### 4. 量化「真命题唯一 / 假命题 <1 节点」与「T 不可乱取」

```bash
python diag_t.py t281
python diag_t.py t1 t3 t5
```

观察：`diag_t2.log` 逐字 —— `T=281`：`TRUE hypothesis: sols=1 nodes=654 … truth_found=True sha_matches=1`，`WRONG hypotheses (7 of them, true shape): avg nodes=0.4 worst=1`；`T=1/3/5`：`sols=79567 / 78554 / 76165 nodes=2000001 capped=True truth_found=False sha_matches=0` ⇒ 加法/差值型关系**伪解爆炸**，必须用乘法化的 T。

### 5. 参数判据实测（间隔表）

```bash
python robust_test.py
```

观察：`my_robust_test.log` 末行逐字 `FAILURES PRESENT [True, True, True, True, False, True, True, True]`（顺序 `T=25×4, 51, 77, 179, 1000025`），其中 `T=51 ok=False time=334.01s`，`T=1000025 ok=True time=4.04s`（间隔 11 勉强过线 ⇒ 明显变慢）⇒ 判据 `min gap ≥ 10` 成立；安全选择是 `T ≡ 25 (mod 256)`。

### 6. 定位 DFS 不收敛的符号扩展 bug

```bash
python trace_true.py t281
```

观察：`trace_true.log` 修复前逐字 `final rho = 1 (must be 0)`（同一份代码对 `T=1` 却是 `final rho = 0`）⇒ 负 `K` 的 `K >> 8i & 0xff` 发生符号扩展；改成非负关系 `T·A + (K + 256^m) = B + 256^m` 后，`diag_t2.log` 的 t281 行给出 `truth_found=True`。

### 7. 全链路自测（协议 mock，非真目标）

```bash
python mock_srv.py 18099 "susctf{mock_flag_271}"
python remote271.py --remote 127.0.0.1:18099
```

观察：`dryrun5.log` 逐字 `[i] N = 7307144070624878236251518445...  (4096 bits)  E = 3` → `[i] offsets ok; sending v = (offset_B + 281^3) mod N` → `[i] all data_A..D + sha256 received` → `[+] payloads recovered: c2=offset#2 k=270 shapeA=(308, 308) shapeB=(309, 309) hyps=124 nodes=5433 0.0s` → `FLAG_TEXT=susctf{mock_flag_271}`（`dryrun6.log` 同，`hyps=88 nodes=5405`；落盘 `remote_transcript.txt` 14739 B / `remote_flag.bin` 21 B）⇒ 收发脚本本身正确，可原样打到真目标。

### 8. 打真目标（单连接取全 + 攻击 + 双校验）

```bash
node "D:\AI\deepseek harness\dsh666\exp\mcp-browser\wsrx-lite.mjs" <traffic> 9999 <localPort>
python ds/run_remote.py 127.0.0.1 29799 25      # 目标端口即隧道暴露的本地端口；用法见脚本 docstring
```

观察：`ds/remote_run_ds.log` 逐字 —— `[*] target 127.0.0.1:29799   T=25 (T%256=25)` → `[*] raw transcript (14720 B) -> ds/remote_transcript_ds.txt` → `[*] using frozen exploit copy ds/attack_t_frozen.py` → `[i] payload bytes: A=649 B=649` → `[+] recovered payload_A & payload_B (… 10 hypotheses, 3439 DFS nodes)` → `[check] sha256(payload_A/B) match service output : True` → `[check] p*q == n : True` → `[+] FLAG = b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'` ⇒ **一次连接内完成，未分解 4096 bit 的 N**。

### 9. 第二条实现独立复算同一份真回显

```bash
python solver271.py --transcript ds/remote_transcript_ds.txt --T 25
python ds/verify_ds.py
```

观察：`REAL_solve_evidence.log` 逐字 `[+] payloads recovered: c2=offset#0 k=18 shapeA=(309, 308) shapeB=(308, 309) hyps=21 nodes=6826 0.0s` → `[+] p*q == n == the service modulus ;  FLAG = b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'`；`ds/verify_ds.log` 逐字 `p*q == n : True | p bits 512 q bits 512`、`INDEPENDENT DECRYPT -> b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'`、`flag len 41 | json flag match: True` ⇒ 两套不同代码从同一份落盘回显各算一次，结果逐字相同。

### 10. 8 项断言总核

```bash
type "exp\seusus-ctf\271-RSA_squared_2\REAL_verify_all.log"
```

观察：逐字 8 行 `PASS - flag verbatim in sibling real-container log` / `PASS - flag verbatim in my independent solve log` / `PASS - flag == ds/flag_ds.txt` / `PASS - flag == real_flag_271.bin` / `PASS - p*q == real service n (1024b)` / `PASS - decrypt(real ciphertext) == FLAG` / `PASS - same p as frozen implementation` / `PASS - 4 service sha256 lines in transcript`，末行 `ALL PASS`。

## 证据与产物路径

> 相对工作区根 `D:\AI\deepseek harness\dsh666\`；下列每条均已用 `Test-Path` / `Get-Item` / `Get-FileHash` 核过（大小与 sha256 为本次复核实测值）。

| 路径 | 大小 | sha256 | 内容 |
|---|---|---|---|
| `exp/seusus-ctf/chal/9/271-RSA_squared_2/chall.py` | 3814 B | `b739b238627cd5e54a785dcdc6d0e37ed8f2bfe86abc0f88de2a43b0e31c42db` | 真附件（114 行） |
| `exp/seusus-ctf/271-RSA_squared_2/chall_orig.py` | 3814 B | `b739b238627cd5e54a785dcdc6d0e37ed8f2bfe86abc0f88de2a43b0e31c42db` | 工作区副本，与真附件同哈希 |
| `exp/seusus-ctf/271-RSA_squared_2/ds/remote_transcript_ds.txt` | 14737 B | `e83bbc8924afb0227e0bf2d71788dc7ff6e08661388c05410b1787acfd989aea` | **真机逐字回显**：`n` / `ciphertext` / `N`(4096b) / `E = 3` / `offset_A..D` / 我方 `v` / `data_A..D` / 服务端 4 行 `sha256(payload)` |
| `exp/seusus-ctf/271-RSA_squared_2/ds/remote_run_ds.log` | 32200 B | `bfadb4b139b72ce3463275fea7f7baeafa22b2b737f83e5a27b0a147f13ac7a0` | 冻结实现的真远端完整运行日志（含 `10 hypotheses, 3439 DFS nodes` / 两条 check / FLAG） |
| `exp/seusus-ctf/271-RSA_squared_2/ds/flag_ds.txt` | 41 B | `1abb68267e437c5edd96bb32a0436abaa0b33a8fb48784a4abc48de904e1e64f` | flag 明文（41 B） |
| `exp/seusus-ctf/271-RSA_squared_2/ds/flag_ds.json` | 789 B | `e9df09b467260376d390f233b758b3ebf3966aa7aabf1efd0ce9ad636f7a9a4c` | `{flag, p, q, n, T=25, sha_ok: true, pq_ok: true}` |
| `exp/seusus-ctf/271-RSA_squared_2/ds/verify_ds.py` | 683 B | `898bb546d2f03ca025a6d8effc2bae98b67f639b40bfe89dd36cbb755bfe017f` | 独立复核脚本（只用落盘回显 + 因子） |
| `exp/seusus-ctf/271-RSA_squared_2/ds/verify_ds.log` | 418 B | `c2dc9ce62ec5053be9b2dbbb5da63091d00d83632dc02b12b4e3542ae87c00be` | `INDEPENDENT DECRYPT -> b'susctf{…}'` |
| `exp/seusus-ctf/271-RSA_squared_2/ds/attack_t_frozen.py` | 10581 B | `83fa4637d2b2e26ba2f2d17230f0250169c35cc8045c672654e25797a3c51bdc`（md5 `732888580590068F7B6DCBFF722A8A88`） | **真机执行的 exp 冻结副本**（本次复核 md5 与源记录一致） |
| `exp/seusus-ctf/271-RSA_squared_2/ds/run_remote.py` | 4533 B | `dc055d5091156c1260d577ec8c938d0040c8961cd4676899f072b5f6e8bbadbf` | 真机一键驱动：取数 → 攻击 → 双校验 → 落盘 |
| `exp/seusus-ctf/271-RSA_squared_2/ds/gen_ds.py` | 2902 B | `26d2ea9acc2f877b816caa473dd5dd474f1524809a631017f6d447706bd29871` | 本地自造实例（seed=777）生成器 |
| `exp/seusus-ctf/271-RSA_squared_2/ds/local_server.py` | 3655 B | `86ac3469c337eeff949909422671174844958b76ccb27436bf6cd2a8b510212f` | 1:1 socket 复刻（`v` 由客户端选） |
| `exp/seusus-ctf/271-RSA_squared_2/REAL_solve_evidence.log` | 498 B | `775a76328aade20bb9731ebe718c74a383db4081649596b53b1b6c3f7fc7c552` | 我的实现跑真 transcript 的原始回显 |
| `exp/seusus-ctf/271-RSA_squared_2/REAL_factors_271.json` | 1732 B | `5e85b182728d54874e60cdf23a80423a38ba8cc09635b618d96fc094d2b0fa62` | 真数据 `p/q/flag` + 还原出的两份 payload |
| `exp/seusus-ctf/271-RSA_squared_2/271-factors.json` | 1732 B | `5e85b182728d54874e60cdf23a80423a38ba8cc09635b618d96fc094d2b0fa62` | 与上一行同哈希（同一份真数据） |
| `exp/seusus-ctf/271-RSA_squared_2/real_flag_271.bin` | 41 B | `1abb68267e437c5edd96bb32a0436abaa0b33a8fb48784a4abc48de904e1e64f` | 真 flag 二进制 |
| `exp/seusus-ctf/271-RSA_squared_2/271-flag.bin` | 41 B | `1abb68267e437c5edd96bb32a0436abaa0b33a8fb48784a4abc48de904e1e64f` | 同上（与 `ds/flag_ds.txt` 同哈希） |
| `exp/seusus-ctf/271-RSA_squared_2/REAL_verify_all.log` | 684 B | `1c3f0081ec46ffcd19f0b6dd41536d42b0ad16209e9d9ce220a6b5399abe25e1` | 8 项断言 → `ALL PASS` |
| `exp/seusus-ctf/271-RSA_squared_2/solver271.py` | 9704 B | `eb0eb8047a59f85ace54749afff58a0e1784e313d749f7f47a74c8e4fff00a42` | 第二条实现（T 可调 + 负 K 处理 + 惰性转移表） |
| `exp/seusus-ctf/271-RSA_squared_2/remote271.py` | 3621 B | `c54723efd760c093db72585aaa717c1f470182b8cb1b0a8ca686ac0d95c4252d` | 取回话 + 解题 + 落盘（TCP） |
| `exp/seusus-ctf/271-RSA_squared_2/my_chall.py` | 4476 B | `be93c1e0910d88a9487b0312cf0becdefb8dcbda98d75faa2261a3984d3e9dcc` | 参数化本地复现（`v` 策略 = `offset_B + T³`） |
| `exp/seusus-ctf/271-RSA_squared_2/mock_srv.py` | 3711 B | `2d60a17d98233ccc2b3373dfc8046a3244e34ec9850695fdc7a80a5376490230` | 按 `chall.py` 逐字协议的 TCP mock |
| `exp/seusus-ctf/271-RSA_squared_2/my_robust_test.log` | 3002 B | `ca146bd41f56412729b566bd14328b7753dd5e896e9f99451e3d5bcae986e67f` | 间隔表实测（T=25/51/77/179/1000025） |
| `exp/seusus-ctf/271-RSA_squared_2/robust_test.py` | 1773 B | `68975173e50ad38c8a20dd30d9d731d024e593d3be64a47288010ea0117fa180` | 上述判据脚本 |
| `exp/seusus-ctf/271-RSA_squared_2/diag_t.py` | 2823 B | `bc8445ec77588cae9b4464e0a466300facca82df9d089dcabbb4383ee5a53591` | 真/假命题代价诊断 |
| `exp/seusus-ctf/271-RSA_squared_2/diag_t2.log` | 1153 B | `ebdcd3be0223cf4b945cd25cd815db3d031b7e02a7d9d59aff061024b4071242` | `t1/t3/t5/t281` 四组诊断原文 |
| `exp/seusus-ctf/271-RSA_squared_2/trans_v1.txt` | 14979 B | `41d4c19d6b674da2324fd486e72cb5ca614238a9ee411d736fcbf4cde3c6415a` | 本地实例回显（配 `solve_v1.log`） |
| `exp/seusus-ctf/271-RSA_squared_2/solved271.json` | 1722 B | `dd3536860a69d9d7ae593267cba1475315b1c53247ffda852a544deec3f701b8` | 本地解（真值 `susctf{local_replica_flag_271}`） |
| `exp/seusus-ctf/271-RSA_squared_2/remote_transcript.txt` | 14739 B | `815b03e1120909fae501b74397e2b657acb712b05bdeb8d9556a65627b3f351c` | mock TCP 全链路回显 |
| `exp/seusus-ctf/271-RSA_squared_2/remote_flag.bin` | 21 B | `48c3ed76c738b8e6eaa5d6d2279c3886d0632b3c0ff31de29a9e7a6cd4bf5f60` | mock flag `susctf{mock_flag_271}`（**非真 flag**） |
| `exp/seusus-ctf/271-RSA_squared_2/attack_t.py` | 11319 B | md5 `E692CE9630964EF1181F9AB5B90E39B8` | 早期版本，后续被别的线改动 ⇒ **不作为证据** |
| `exp/seusus-ctf/271-RSA_squared_2/INDEPENDENT-LINE-NOTES.md` | 3231 B | `d48da99fcb7f878bc9cfd7a28a346227c41989c897f6af13252408624ffbdcaf` | 第二条 agent 线的独立判据与死路 |
| `exp/seusus-ctf/271-RSA_squared_2/271-NOTES.md` | 8290 B | `4d7a7dce871093bcdb97f18885ab8374b860bb92e6a14d130394896ffca41a2c` | 完整解法 + 死路证明 + 环境坑 |
| `exp/seusus-ctf/271-RSA_squared_2/271-EVIDENCE.md` | 3543 B | `61d8e306fd55c5b1bc292d21e9d8917f5457aa791a7ba35778ef6ea912c5e11e` | 证据索引 E1–E11 |
| `exp/seusus-ctf/271-RSA_squared_2/271-LEDGER.md` | 2515 B | `643b9c0ec4451355471b544840fcdd0a8f61c98adec66bca5dd4c0aa5cd1b44e` | 本题 flag 台账（含验证链） |
| `exp/seusus-ctf/271-RSA_squared_2/README_FLAG.md` | 1663 B | `63ad9b23691bfe09b898478faf35446f8da8118d3e10068d6d0f91d23b188218` | 交付物指针（真/本地值防误读说明） |
| `exp/seusus-ctf/271-RSA_squared_2/gen_batch.log` | 9574 B | `c649c8de4fc28ae44b679f92c874fb34ad3e263d14a1b389d6a90a27545e7698` | 本地批量复现（`root_B == T ? True`） |
| `exp/seusus-ctf/271-RSA_squared_2/solve_v1.log` | 602 B | `b30088329c1fe3901baa3f248fb70b4533f3a4118002e2b7ff6b04890d4a59b4` | 本地首次全通日志 |

- 台账：`exp/seusus-ctf/271-RSA_squared_2/271-LEDGER.md`（本题单页台账）；`REAL_verify_all.log` 为该台账第 2–4 条的机器核验。

## 有效路线

一句话链路：
`同一连接内 2→取 n/ciphertext，1→取 N(4096b)/E=3/offset_A..D` → `发 v = (offset_B + T³) mod N（T=25）使 B 步乘数 root_B 精确等于已知常量 T` → `掩码退化成已知系数整数关系 int(payload_B) = T·int(payload_A) + K` → `两份 payload 末字节恒为 '\n' 在 mod 256 下钉死回绕 k，搜索空间 (T+1)→1` → `逐字节进位 DFS（T≡25 mod 256 ⇒ 每位 ≤1 候选）还原 index 1/2 两份 payload，服务端 sha256 收尸` → `两点插值 p=(2P₁−P₂) mod M、q=(2Q₁−Q₂) mod M` → `p·q == n 自检 → d = e⁻¹ mod lcm(p−1,q−1) → 解密出旗`。
**全程未分解那个 4096 bit 的 N。**

## 失败与调整

- **高位泄漏走 HNP/Coppersmith 恢复 p** ⇒ 窗口 `10^192 ≈ 2^638` 比 p 的 `2^512` 还粗，**0 bit 信息**（`271-NOTES.md` §2(A) / `INDEPENDENT-LINE-NOTES.md` §3）。
  ⇒ 调整：不再试图反推 p，转而用「`v` 是我自选的」这一自由度，把未知乘数 `root_i` **钉成已知常量 T**，让整条掩码递推变成已知系数的整数关系。
- **T 随便取（实测 T=51）** ⇒ `my_robust_test.log`：`T=51 ok=False time=334.01s`，10 个像最小间隔 1 ⇒ 每位 2 叉 ⇒ `2^650` 级爆炸（T=1000025 间隔 11 也已明显变慢，4.04 s）。
  ⇒ 调整：开跑**之前**先算 `T·d mod 256`（d=0..9）的最小间隔，要求 `≥ 10`（数字窗宽）；选 `T ≡ 25 (mod 256)`（T=25 最优、T=281 同样可用）。
- **T=1 的加法/差值关系** ⇒ `diag_t2.log`：`TRUE hypothesis: sols=79567 nodes=2000001 capped=True truth_found=False`；另见 `INDEPENDENT-LINE-NOTES.md` §3「DFS 2 秒出 13.5 万解」——两串 ASCII 数字**逐字节差值极小**，每位 ~6 候选。
  ⇒ 调整：必须**乘法化**（T 要能把字节"混开"），加法型关系只是精确但毫无分离性。
- **负 K 时 DFS 永远不收敛** ⇒ `trace_true.log` 逐字 `final rho = 1 (must be 0)`（同一份代码在 T=1 时是 `final rho = 0`）。
  ⇒ 调整：`K >> 8i & 0xff` 对负数发生符号扩展；先把关系化成非负式 `T·A + (K + 256^m) = B + 256^m`（`m` 取同时大于 `|K|` 与 `B` 的字节数），修完 t281 即 `truth_found=True`。
- **想「两个 root 同时已知」以简化递推** ⇒ 条件等价于 `t³ − u³ ≡ D (mod N)`，即在不可分解的 4096 bit `Z_N` 内开立方 ⇒ **等价于分解 N**。
  ⇒ 调整：一次连接只钉**一个** root（B 步），第二份 payload 靠结构关系够出来。
- **只还原一份 payload** ⇒ 单 share 只有 `P_A, Q_A` 两条方程、`p,q,a,b` 四个未知（a,b 各 1024 bit），额外约束仅 `p·q = n`，欠定。
  ⇒ 调整：目标定为**同一连接内还原 index 1 与 index 2 两份 payload**（先 `2` 后 `1`，因为 `1` 每进程仅一次）。
- **本机环境坑**：pwntools `process()` 在本机挂死（Windows 管道）、端口 `27299` 被 Windows 排除（`WinError 10013`）。
  ⇒ 调整：自测改走 **mock TCP**（`mock_srv.py` + `remote271.py --remote 127.0.0.1:18099`），端口换 18099；真机走纯 socket 的 `remote()` / `ds/run_remote.py`。
- **同一目录并行两条 agent 线互覆 transcript**（`local_transcript.txt` / `local_truth.json` / `local_N_cache.json` 被覆盖；均为本地复刻输出、非证据）。
  ⇒ 调整：真机执行固定用**冻结副本** `ds/attack_t_frozen.py` 并在开跑前记 md5（本次复核 md5 `732888580590068F7B6DCBFF722A8A88`，与源记录一致）；早期 `attack_t.py` 之后被别的线改过（md5 `E692CE9630964EF1181F9AB5B90E39B8`）⇒ 不再引用它作证据。
- **第二次真机复核（换 T=281）** ⇒ 隧道侧 `EOFError`（实例已回收、槽位让出），未取到第二次回显。
  ⇒ 调整：不再追第二次回显，改用「首轮**服务端 sha256 双向一致 + `p·q == n`**」作为充分判据，并补两路**离线**独立复算（`solver271.py` 与 `ds/verify_ds.py`）。

## 结果及验证方法

- **结果**：`susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}`（真机单连接取得）
- **① 真机服务端自证（哈希判等）**：`ds/remote_run_ds.log` 逐字 `[check] sha256(payload_A/B) match service output : True` —— 我们还原出的两份 payload 的 sha256 等于服务端打印的 `99490f2d…a93c0` / `6363ed8a…f24a8`。
- **② 独立复算（换代码、只用落盘回显 + 因子）**：`ds/verify_ds.py`（13 行，只读 transcript 与 `flag_ds.json`）→ `ds/verify_ds.log` 逐字 `p*q == n : True | p bits 512 q bits 512`、`INDEPENDENT DECRYPT -> b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'`、`flag len 41 | json flag match: True`。
- **③ 第二条实现在同一份真 transcript 上复算**：`REAL_solve_evidence.log` → `hyps=21 nodes=6826 0.0s` + `p*q == n == the service modulus` + 同一 flag；且解出的 `p` 与冻结实现**逐字相同**：`p = 11495973558781830711813071184619639228311571163959898219122025394448816187283602243503696350047766864543289138265034426137582745560674519624676634545667643`（`REAL_factors_271.json` vs `ds/remote_run_ds_T25.log`）。
- **④ 对照实验（参数判据可复现）**：`diag_t2.log` 中同族实例 `T=281` 真命题 `sols=1 nodes=654 truth_found=True`，`T=1/3/5` 真命题 `nodes=2000001 capped=True truth_found=False`；`my_robust_test.log` 中 `T=25/77/179 ok=True 0.01–0.02 s` vs `T=51 ok=False 334.01 s` ⇒ 「T 的分离性判据」在真机参数（T=25）与反例（T=51）两侧都对得上。
- **⑤ 8 项断言总核**：`REAL_verify_all.log` 逐字 `PASS - decrypt(real ciphertext) == FLAG`、`PASS - p*q == real service n (1024b)`、`PASS - same p as frozen implementation`、`PASS - 4 service sha256 lines in transcript` … 末行 `ALL PASS`。
- **⑥ 字节级核验（本次复核实测）**：
  - `ds/flag_ds.txt` 文件大小 **41 B == flag 字符串长度 41**（`len=41`），全文 hexdump：
    `73 75 73 63 74 66 7b 77 48 61 61 40 61 61 74 5f 43 34 6e 2d 31 31 49 49 49 31 6c 49 4c 63 67 5f 64 30 5f 38 66 37 35 31 7d`（首字节 `73`='s'、末字节 `7d`='}'）。
  - `ds/flag_ds.txt` / `real_flag_271.bin` / `271-flag.bin` 三者 41 B、sha256 同为 `1abb68267e437c5edd96bb32a0436abaa0b33a8fb48784a4abc48de904e1e64f`；`271-factors.json` 与 `REAL_factors_271.json` 同为 1732 B、sha256 同为 `5e85b182728d54874e60cdf23a80423a38ba8cc09635b618d96fc094d2b0fa62` ⇒ 冻结实现与我的实现在 `p/q/flag` 上逐字节一致。
  - 真回显算术复核：`(v − offset_B) mod N == 25³ = 15625 → True`；`n` 1024 bit、`p/q` 各 512 bit、`p·q == n`。
- **⑦ 本地方法复现（同一方法，非真数据）**：`solve_v1..v3` / `solve_r1..r5` / `solve_w1..w2` / `dryrun5-6` 共 11 次本地复现全部出解（本地真值 `susctf{local_replica_flag_271}` / `susctf{mock_flag_271}`，**不是真 flag**，仅证明方法正确）。
- **平台提交状态**：本工作区**未记录**提交动作（`271-LEDGER.md` 记「按纪律由主控决定 / 未提交」）——本节结论只到「真机回显 + 双路独立复算逐字一致」，逐字 flag 见下节。
- 已按题面 `susctf{...}` 小写前缀记录。

## exp

真机执行的脚本是**冻结副本** `ds/attack_t_frozen.py`（md5 `732888580590068F7B6DCBFF722A8A88`，开跑前记录、本次复核一致）；下列代码与该文件逐字相同，仅在最上方加两行注释（保存路径 + md5）。用法：`python attack_t_frozen.py --transcript local_transcript.txt` 或 `python attack_t_frozen.py --remote 127.0.0.1:<port>`（真机驱动见 `ds/run_remote.py`，它 import 该冻结副本并做双校验）。

```python
# 保存路径: exp/seusus-ctf/271-RSA_squared_2/ds/attack_t_frozen.py
# md5 732888580590068F7B6DCBFF722A8A88（真机执行的冻结副本，代码逐字；仅加本两行注释）
"""attack_t.py -- SUSCTF 2026 #271 "RSA squared 2"  (WORKING attack)

WHY THE LCG FALLS
-----------------
get_participant() masks payload_i with  s_i = (root_i*s_{i-1} + choice(offsets)) mod N,
where  root_i = (v - offset_i)^d  and  3d = 1 (mod lambda(N)),  so  root_i^3 = v - offset_i.

We control v.  Pick      v = (offset_B + T^3) mod N          (B = 2nd participant, index 2)
=>  (v - offset_B) = T^3  =>  root_B = (T^3)^d = T^(3d) = T   (mod N)   EXACTLY, T known.

Hence with  c2 = choice(offsets)  (one of 4 KNOWN offsets) and  k = floor((T*s_A + c2)/N):

    s_B = T*s_A + c2 - k*N ,   k in [0, T]
    payload_B = data_B - s_B = data_B - T*(data_A - payload_A) - c2 + k*N

    ==>   int(payload_B) = T * int(payload_A) + K ,   K = data_B - T*data_A - c2 + k*N

Both payloads are pure ASCII of a known layout
    "index = i\np_share = <308|309 digits>\nq_share = <308|309 digits>\n"
so every byte position has a small allowed set.  The relation is byte-local and, crucially,
for odd T with T mod 256 = 25 the TEN images  T*digit mod 256  are 25 apart, i.e. any
10-wide allowed window contains AT MOST ONE of them  ==>  the carry DFS is (essentially)
deterministic:  given the low bytes, a_i is forced.  Wrong (c2,k) die within a few bytes.
The last byte of both payloads is '\n' (0x0a), which pins k to a single residue mod 256:

    k*N = 10 - 10T - data_B + T*data_A + c2   (mod 256)      (N odd => invertible)

sha256(payload) from the service verifies the recovered payloads; then
    p = (2*p_share_A - p_share_B) mod MODULUS ,   q likewise  ->  factor n -> decrypt flag.

Usage:
  python attack_t.py --transcript local_transcript.txt
  python attack_t.py --remote 127.0.0.1:27200
"""
import hashlib
import json
import os
import re
import sys

MODULUS = 2**1024 + 643
T = int(os.environ.get('T', '25'))   # odd, T mod 256 == 25 -> images T*digit mod 256 are 25 apart
DIGITS = frozenset(range(0x30, 0x3a))
ZERO = frozenset([0])
PREFIX = "index = {i}\np_share = "
SEP = "\nq_share = "
HERE = os.path.dirname(os.path.abspath(__file__))
sys.setrecursionlimit(10000)


# --------------------------------------------------------------------------- parse
def parse_transcript(text):
    d = {'data': {}, 'sha': {}, 'offsets': [], 'raw': text}
    pending = None
    for line in text.splitlines():
        line = line.strip()
        hit = False
        for pat, key in ((r'n = (\d+)', 'n'), (r'ciphertext = (\d+)', 'ct'),
                         (r'N = (\d+)', 'N'), (r'E = (\d+)', 'E')):
            m = re.fullmatch(pat, line)
            if m:
                d[key] = int(m.group(1))
                hit = True
                break
        if hit:
            continue
        m = re.fullmatch(r'offset_([ABCD]) = (\d+)', line)
        if m:
            d['offsets'].append(int(m.group(2)))
            continue
        m = re.fullmatch(r'data_([ABCD]) = (\d+)', line)
        if m:
            d['data'][m.group(1)] = int(m.group(2))
            pending = m.group(1)
            continue
        m = re.fullmatch(r'sha256\(payload\) = ([0-9a-f]{64})', line)
        if m:
            d['sha'][pending] = m.group(1)
    if (not all(k in d for k in ('n', 'ct', 'N'))
            or len(d['data']) != 4 or len(d['sha']) != 4 or len(d['offsets']) != 4):
        raise SystemExit('transcript incomplete')
    return d


def payload_len(val):
    """payload starts with 'i' (0x69) -> bitlen = 8L-1; mask < 2^4096 never changes it"""
    return (val.bit_length() + 1) // 8


def byte_sets(L, idx, kP, kQ):
    prefix = PREFIX.format(i=idx).encode()
    sep = SEP.encode()
    assert len(prefix) + kP + len(sep) + kQ + 1 == L, (L, kP, kQ)
    S = [frozenset([c]) for c in prefix]
    S += [DIGITS] * kP
    S += [frozenset([c]) for c in sep]
    S += [DIGITS] * kQ
    S += [frozenset([0x0a])]
    return S


def shapes(L, tier=1):
    tot = L - 32
    rng = (304, 310) if tier == 1 else (295, 320)
    return [(kP, tot - kP) for kP in range(rng[0], rng[1] + 1)
            if rng[0] <= tot - kP <= rng[1]]


# ------------------------------------------------------------- carry DFS on B = T*A + K
def dfs_relation(LA, SA, LB, SB, K, node_cap=200000, max_sols=4):
    """all (A,B) with int(B) = T*int(A) + K ; state rho_i = (T*A_i + K - B_i)/256^i"""
    m = max(LA, LB)
    Tinv = pow(T, -1, 256)
    A = bytearray(LA)
    B = bytearray(LB)
    sols = []
    nodes = [0]
    stop = [False]

    def rec(i, rho):
        nodes[0] += 1
        if stop[0] or nodes[0] > node_cap:
            return
        if i == m:
            if rho == 0:
                sols.append((bytes(A), bytes(B)))
                if len(sols) >= max_sols:
                    stop[0] = True
            return
        aset = SA[LA - 1 - i] if i < LA else ZERO
        bset = SB[LB - 1 - i] if i < LB else ZERO
        if len(bset) <= len(aset):                     # invert: a = (b - rho)/T mod 256
            for b in bset:
                a = ((b - rho) * Tinv) & 0xff
                if a not in aset:
                    continue
                if i < LA:
                    A[LA - 1 - i] = a
                if i < LB:
                    B[LB - 1 - i] = b
                rec(i + 1, (rho + T * a - b) >> 8)
        else:
            for a in aset:
                b = (rho + T * a) & 0xff
                if b not in bset:
                    continue
                if i < LA:
                    A[LA - 1 - i] = a
                if i < LB:
                    B[LB - 1 - i] = b
                rec(i + 1, (rho + T * a - b) >> 8)

    rec(0, K)
    return sols, nodes[0]


def recover_AB(d, log=print):
    dA, dB = d['data']['A'], d['data']['B']
    N = d['N']
    LA, LB = payload_len(dA), payload_len(dB)
    log(f'[i] payload bytes: A={LA} B={LB}')
    Ninv = pow(N, -1, 256)
    tried = nodes = 0
    for tier in (1, 2):
        for c2 in d['offsets']:
            # k mod 256 from the known last byte '\n' of both payloads
            k0 = ((10 - 10 * T - dB + T * dA + c2) * Ninv) % 256
            for k in range(k0, T + 1, 256):
                K = dB - T * dA - c2 + k * N
                for (kPA, kQA) in shapes(LA, tier):
                    for (kPB, kQB) in shapes(LB, tier):
                        try:
                            SA = byte_sets(LA, 1, kPA, kQA)
                            SB = byte_sets(LB, 2, kPB, kQB)
                        except AssertionError:
                            continue
                        sols, nd = dfs_relation(LA, SA, LB, SB, K)
                        tried += 1
                        nodes += nd
                        for (pA, pB) in sols:
                            if (hashlib.sha256(pA).hexdigest() == d['sha']['A']
                                    and hashlib.sha256(pB).hexdigest() == d['sha']['B']):
                                log(f'[+] recovered payload_A & payload_B '
                                    f'(tier={tier} c2=offset wrap_k={k} '
                                    f'shape_A=({kPA},{kQA}) shape_B=({kPB},{kQB}); '
                                    f'{tried} hypotheses, {nodes} DFS nodes)')
                                return pA, pB
    log(f'[-] not found ({tried} hypotheses, {nodes} DFS nodes)')
    return None, None


# --------------------------------------------------------------------------- exploit
def attack(d, log=print):
    log(f'[i] n  = {d["n"]} bits={d["n"].bit_length()}')
    pA, pB = recover_AB(d, log)
    if pA is None:
        return None
    m1 = re.search(rb'index = (\d+)\np_share = (\d+)\nq_share = (\d+)', pA)
    m2 = re.search(rb'index = (\d+)\np_share = (\d+)\nq_share = (\d+)', pB)
    i1, P1, Q1 = int(m1.group(1)), int(m1.group(2)), int(m1.group(3))
    i2, P2, Q2 = int(m2.group(1)), int(m2.group(2)), int(m2.group(3))
    log(f'[+] payload_A: index={i1}, payload_B: index={i2}')
    p = (2 * P1 - P2) % MODULUS
    q = (2 * Q1 - Q2) % MODULUS
    log(f'[i] p = {p}')
    log(f'[i] q = {q}')
    if p * q != d['n']:
        log('[-] p*q != n')
        return None
    from math import lcm
    from Crypto.Util.number import inverse, long_to_bytes
    dd = inverse(65537, lcm(p - 1, q - 1))
    flag = long_to_bytes(pow(d['ct'], dd, d['n']))
    log(f'[+] FLAG = {flag!r}')
    return {'p': p, 'q': q, 'flag': flag, 'payload_A': pA, 'payload_B': pB}


def grab_remote(host, port, log=print):
    from pwn import remote, context
    context.log_level = 'error'
    io = remote(host, port)
    txt = []
    io.recvuntil(b'4. Exit\n')
    io.sendline(b'2')
    io.recvuntil(b'n = ');          n = io.recvline().strip().decode()
    io.recvuntil(b'ciphertext = '); ct = io.recvline().strip().decode()
    txt += [f'n = {n}', f'ciphertext = {ct}']
    io.recvuntil(b'4. Exit\n')
    io.sendline(b'1')
    io.recvuntil(b'N = '); N = int(io.recvline().strip())
    io.recvuntil(b'E = '); E = io.recvline().strip().decode()
    txt += [f'N = {N}', f'E = {E}']
    offs = []
    for ch in 'ABCD':
        io.recvuntil(f'offset_{ch} = '.encode())
        o = int(io.recvline().strip())
        offs.append(o)
        txt.append(f'offset_{ch} = {o}')
    assert N % 2 == 1 and __import__('math').gcd(T, N) == 1
    v = (offs[1] + pow(T, 3)) % N
    io.recvuntil(b'v = ')
    io.sendline(str(v).encode())
    txt.append(f'v = {v}')
    for ch in 'ABCD':
        io.recvuntil(f'data_{ch} = '.encode())
        txt.append(f'data_{ch} = {io.recvline().strip().decode()}')
        io.recvuntil(b'sha256(payload) = ')
        txt.append(f'sha256(payload) = {io.recvline().strip().decode()}')
    io.close()
    return '\n'.join(txt) + '\n'


def main():
    args = sys.argv[1:]
    if args and args[0] == '--remote':
        host, port = args[1].split(':')
        text = grab_remote(host, int(port))
        with open(os.path.join(HERE, 'remote_transcript.txt'), 'w') as f:
            f.write(text)
        print('[i] transcript saved -> remote_transcript.txt')
    else:
        if args and args[0] == '--transcript':
            args = args[1:]
        path = args[0] if args else os.path.join(HERE, 'local_transcript.txt')
        text = open(path).read()
    res = attack(parse_transcript(text))
    if res:
        with open(os.path.join(HERE, '271-flag.bin'), 'wb') as f:
            f.write(res['flag'])
        with open(os.path.join(HERE, '271-factors.json'), 'w') as f:
            json.dump({'p': str(res['p']), 'q': str(res['q']),
                       'flag': res['flag'].decode(errors='replace')}, f, indent=1)
        print('FLAG_TEXT=' + res['flag'].decode(errors='replace'))
    else:
        sys.exit(2)


if __name__ == '__main__':
    main()
```

运行输出（照抄 `ds/remote_run_ds.log` 的真机回显，逐字）：

```text
[*] target 127.0.0.1:29799   T=25 (T%256=25)
[*] raw transcript (14720 B) -> ds/remote_transcript_ds.txt
[*] using frozen exploit copy ds/attack_t_frozen.py
[i] n  = 140960750422571188951930630883753285560067211635463662155468384567640484719312253697782308670784932326076939394015058409205300177947069687654359890995616778541102277438093911551055458426432099052199642101811895250829430310208590825740844635921674206614223367272540052668598735859901067540168506464282243665909 bits=1024
[i] payload bytes: A=649 B=649
[+] recovered payload_A & payload_B (tier=1 c2=offset wrap_k=18 shape_A=(309,308) shape_B=(308,309); 10 hypotheses, 3439 DFS nodes)
[+] payload_A: index=1, payload_B: index=2
[i] p = 11495973558781830711813071184619639228311571163959898219122025394448816187283602243503696350047766864543289138265034426137582745560674519624676634545667643
[i] q = 12261749707565269997465242813016607463313258788671151637883224622723805851773446263888709935801556562605180333500067952269426144855172272512700958722430863
[+] FLAG = b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'
[check] sha256(payload_A/B) match service output : True
[check] p*q == n                                  : True
[check] p,q bits 512/512
[+] FLAG = b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'
[+] saved -> ds/flag_ds.txt , ds/flag_ds.json
```

第二条实现（`solver271.py`）在同一份真 transcript 上的运行输出：

```text
[i] n bits=1024
[i] --- shape pass kP in (306, 311) ---
[i] payload bytes A=649 B=649  N=4096b  T=25
[i] shape candidates: A=6 B=6
[+] payloads recovered: c2=offset#0 k=18 shapeA=(309, 308) shapeB=(308, 309) hyps=21 nodes=6826 0.0s
[i] shares A(index 1) P1=10818312786445437139...  B(index 2) P2=36596942242677152018...
[i] p bits=512 q bits=512
[+] p*q == n == the service modulus ;  FLAG = b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'
FLAG_TEXT=susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}
```

独立复核（`ds/verify_ds.py`，只用落盘回显 + 因子重算）：

```text
p*q == n        : True | p bits 512 q bits 512
ciphertext src  : remote transcript, digest lines: 4
INDEPENDENT DECRYPT -> b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'
flag len 41 | json flag match: True
```

## 最终 Flag

```text
susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}
```
