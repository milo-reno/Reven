# SUSCTF@2026 正赛 271 «RSA squared 2»（Crypto/Medium 600）完整题解

**flag：`susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}`** —— 真机**单连接**取得；
校验：还原出的两个 payload 与服务端打印的 `sha256(payload)` **逐字节一致**，且 `p·q == n`（n 为服务端 1024bit 模数）。
**全程未分解那个 4096bit 的 N。**

---

## 1. 题面、附件与服务形态

- **附件**：`exp/seusus-ctf/chal/9/271-RSA_squared_2/chall.py`（114 行 / 3814 B，逐字对照）。
- **服务形态**：每次连接 = 一个新进程 = 一个新 `Dealer`（实测跨连接 `n` 不同）；菜单四选一：

| 选项 | 行为 |
|---|---|
| `1. Become one of participants` | 调 `get_participant(dealer)`；**每进程仅一次**（`used` 置真，再选只打印 `Only once!`） |
| `2. Get ciphertext` | 打印 `n = {dealer.n}`（1024bit）与 `ciphertext = flag^65537 mod n` |
| `3. Encrypt your message` | 任意明文加密 oracle（同一个 `n`、`e = 65537`） |
| `4. Exit` | 退出 |

- **Dealer（逐字语义）**：`key = RSA.generate(1024, e=65537)`；`a, b = randbelow(MODULUS)`；四个 `Participant(index=1..4, key.n, key.e, (key.p + a·index) % MODULUS, (key.q + b·index) % MODULUS)`。
  出旗路径 = 拿到 `key.p`、`key.q` ⇒ `d = inverse(65537, lcm(p−1, q−1))` ⇒ 解 `ciphertext`。
- **participant 掩码（`get_participant`）**：
  ```
  key = RSA.generate(RSA_BITS * 4, e=3)          # 4096bit N，d 未知
  print(N, E=3, offset_A..offset_D)              # offsets = 4 个互不相同的 randbelow(N)
  v = int(input("v = "))                         # 0 <= v < N，由我们选
  lcg_secret = (v + choice(offsets)) % N
  for i, ch in enumerate("ABCD"):
      payload = f"index = {i+1}\np_share = {P_i}\nq_share = {Q_i}\n".encode()
      root = pow((v - offsets[i]) % N, key.d, N)          # root^3 ≡ v - offsets[i] (mod N)
      lcg_secret = (root * lcg_secret + choice(offsets)) % N
      print(f"data_{ch} = {bytes_to_long(payload) + lcg_secret}")   # ← 不加模！
      print(f"sha256(payload) = {sha256(payload).hexdigest()}")
  ```
  `payload` 是**纯 ASCII 固定版式**（`"index = i\np_share = <d_P 位数字>\nq_share = <d_Q 位数字>\n"`，约 648–651 B），
  `choice(offsets)` 的加数**必在 4 个已知 offset 内**，`data` 与 payload **不做 mod**（服务端还附赠 payload 的 sha256）。

---

## 2. 一句话定性：缺口是「需要两个 share」，而 LCG 只允许控制一个 root

1. share 是 **mod M 的等差数列**：`P_i = (p + a·i) mod M`（`M = 2^1024 + 643`，a 为 1024bit 随机）。
   `recover_factors` 的式子 `(y·P_x − x·P_y)·inv(y−x) mod M` 需要**同一连接内的两个 share**才能消掉 a
   —— 单个 payload（一个 share 对 `P_i`、`Q_i`）**在信息上不够**：(p, q, a, b) 四个未知量只被 `p·q = n` 约束，等于没给。
   ⇒ 目标必须是**完整还原两个 payload**（例如 index 1 与 index 2）。
2. LCG 的乘法器 `root_i = (v − o_i)^d mod N`（`d` 是 4096bit 私钥，未知）挡住了一切直接推算。
   但 `root_i³ ≡ v − o_i (mod N)`；想**同时**让两个 root 已知 ⟺ 解 `t³ − u³ ≡ D (mod N)` ⟺ **等价于分解 N**（见 §6 死路③）。
3. **破局点：`v` 是我们自选的**。取
   `v = (o_i + T³) mod N` ⇒ `root_i = (T³)^d = T^{3d} ≡ T (mod N)`（因 `3d ≡ 1 (mod λ(N))`，T 与 N 互素）
   —— **让某一轮的 root 精确等于我们已知的 T，完全不依赖 d**。这既是「已知 root」，也把掩码递推变成一条**已知系数的整数关系**。

---

## 3. 完整攻击链（可照抄）

**Step 0**（同一连接内完成）：先选 `2` 拿 `n`、`ciphertext`；再选 `1` 拿 `N`(4096bit)、`E=3`、`offset_A..D`。

**Step 1 发 v**：`T = 25`（选法见 §4），
```
v = (offset_B + T**3) % N          # B = index 2 的 participant
⇒ root_B = T
⇒ s_B ≡ T·s_A + c2 (mod N),   c2 = choice(offsets) ∈ {offset_A..D}
⇒ payload_B = data_B − s_B = data_B − T·(data_A − payload_A) − c2 + k·N      (k = ⌊(T·s_A + c2)/N⌋ ∈ [0, T])
```
即**乘法型精确关系**（这是全题的枢纽）：
```
int(payload_B) = T · int(payload_A) + K ,      K = data_B − T·data_A − c2 + k·N
```

**Step 2 锁 k（mod 256 同余类）**：两个 payload 的**末字节恒为 `\n` = 0x0a = 10** ⇒ `int(payload) ≡ 10 (mod 256)`：
```
T·10 + K ≡ 10 (mod 256)
⇒ k ≡ N⁻¹ · (10 − 10T − data_B + T·data_A + c2)   (mod 256)        # N 为奇数，2 可逆
```
把 k 的搜索空间从 `T+1` 个直接压到 `(T+1)/256` 个（T=25 时 **1 个**）。

**Step 3 逐字节进位 DFS**：未知量只剩 `c2`（4 个候选）与逐字节的数字。
以 `rho := (T·A_i + K − B_i)/256^i` 为状态，从**最低字节**往高位走：
```
b = (rho + T·a) & 0xff          # 给定 A 侧字节 a，B 侧字节被唯一确定
要求 a、b 都落在该位置的允许集合里（数字位 = [0x30,0x39]；分隔符位 = 固定字节；末位 = 0x0a）
```
`T` 选得好时每位候选 ≤ 1（§4），DFS 退化成一棵近乎单链的树。

**Step 4 sha256 收敛**：对每个 `(c2, k, 形状)` 假设跑完 DFS，用服务端打印的 `sha256(payload_A/B)` 判唯一
（注意它是**唯一性判据**，不是搜索判据 —— 必须先把候选压到可枚举）。

**Step 5 还原 share 并出旗**：
```
p = (2·P_A − P_B) mod M ,   q = (2·Q_A − Q_B) mod M        # 等差数列两点插值（index 1,2）
assert p*q == n
d = inverse(65537, lcm(p−1, q−1)) ;  flag = long_to_bytes(pow(ciphertext, d, n))
```

**真机实测**（`ds/remote_run_ds_T25.log`，逐字）：
```
[i] payload bytes: A=649 B=649
[+] recovered payload_A & payload_B (tier=1 c2=offset wrap_k=18 shape_A=(309,308) shape_B=(308,309); 10 hypotheses, 3439 DFS nodes)
[check] sha256(payload_A/B) match service output : True
[check] p*q == n                                  : True
[+] FLAG = b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'
```

---

## 4. 参数判据（本题精华）：T 不能乱取

DFS 每一位的分叉数 = 「有多少个 A 侧候选字节 `a` 使 `(rho + T·a) mod 256` 仍落在数字窗内」。
数字窗宽 = 10（`0x30..0x39`）。于是有**充分条件**：

> **`{T·digit mod 256 | digit ∈ 0..9}` 这 10 个像的「最小间隔 ≥ 10」⇒ 任何 10 宽窗口最多命中 1 个像 ⇒ 每位候选 ≤ 1 ⇒ DFS 近乎确定性。**

（`{T·d}` 与 `{T·(0x30+d)}` 只差一个整体平移 `T·0x30`，**间隔结构相同**，所以两种写法等价。）

| T | T mod 256 | 10 个像的最小间隔 | 实测结果（`my_robust_test.log`，本地复刻，同一实例族） |
|---|---|---|---|
| **25** | 25 | **25** | ✅ `ok=True time=0.02s`（verbose 那次 5 hypotheses / 1894 nodes）；**真机 T=25：10 hypotheses / 3439 nodes** |
| 77 | 77 | 25 | ✅ `ok=True time=0.02s` |
| 179 | 179 | 25 | ✅ `ok=True time=0.01s` |
| 1000025 | 89 | 11（勉强过线） | ✅ 但明显变慢：`ok=True time=4.04s` |
| **51** | 51 | **1** | ❌ 出现 2 叉 ⇒ ~2^650：`ok=False time=334.01s`（爆炸失败） |

`my_robust_test.log` 末行逐字：`FAILURES PRESENT [True, True, True, True, False, True, True, True]`（顺序：T=25×4、51、77、179、1000025）。

**安全选择**：`T ≡ 25 (mod 256)` 时 `T·d mod 256 = 25d mod 256`，10 个像为
`{0,25,50,…,225}` 的平移 ⇒ **间隔恒为 25**，无条件满足上式（T=25、281 都属于这一类）。
反过来，`T ≡ 51 (mod 256)` 之类会退化到间隔 1（`51·1=51`、`51·6=306≡50`），必须避开。

---

## 5. 证据链（全部已落盘）

| 文件 | 内容 / 关键逐字行 |
|---|---|
| `ds/remote_transcript_ds.txt`（=`…_T25.txt`，14737 B） | **真机逐字回显**：`n`、`ciphertext`、`N`(4096bit)、`E=3`、`offset_A..D`、我们发出的 `v`、`data_A..D`、**服务端 4 行 `sha256(payload)`** |
| `ds/remote_run_ds.log`（=`…_T25.log`，32200 B） | `recovered payload_A & payload_B (… 10 hypotheses, 3439 DFS nodes)`、`sha256(payload_A/B) match service output : True`、`p*q == n : True`、`FLAG = b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'` |
| `ds/flag_ds.txt`（41 B）/ `ds/flag_ds.json` | flag 明文；`{p, q, n, T=25, sha_ok: true, pq_ok: true}` |
| `ds/verify_ds.py` / `ds/verify_ds.log` | **独立重算**（只用落盘回显 + 因子）：`p*q == n : True`、`INDEPENDENT DECRYPT -> b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'`、`flag len 41`、`json flag match: True` |
| `ds/attack_t_frozen.py` | 实际执行的 exp **冻结副本**，md5 **`732888580590068F7B6DCBFF722A8A88`** |
| `ds/gen_ds.py` / `ds/trans_ds.txt` / `ds/truth_ds.json` / `ds/solve_local.py` | 我自己的**独立本地实例**（seed=777）端到端复现：`7 hypotheses, 2515 DFS nodes` → `susctf{ds_fresh_local_instance_271}` |
| `ds/local_server.py` / `ds/run_remote.py` | 1:1 socket 复刻（v 由客户端选）与真机一键脚本（取数 → 攻击 → 双校验 → 落盘） |
| `ds/README_evidence.md` | 证据索引（含本表） |

> 注：`../attack_t.py` 之后被别的 agent 线改过（现 md5 `E692CE9630964EF1181F9AB5B90E39B8`，19:14:04）。
> **真机执行的是冻结副本**（运行日志里有 `[*] using frozen exploit copy ds/attack_t_frozen.py`），
> 该副本 md5 在开跑**之前**已记录，故 exp 与证据一一对应。

---

## 6. 死路（带证明 —— 本题最贵的资产）

**① 「高位泄漏 → Coppersmith/格恢复 p」彻底不通（比"窗口不够"更根本）**
`data = int(payload) + s`、`s < N`，而 `payload ≈ 5200bit > N = 4096bit` ⇒ 每次泄漏 payload 高 ≈1096bit
（= 20 字节版式前缀 + **P_i 的前 ~117 位十进制** ≈ 385bit）。看起来正是给 Coppersmith 用的"已知高位"。
但：share 是 mod M 的等差数列且 **p 只有 512bit**，已知 P_1 时
`P_2 = 2P_1 − p (mod M)` 对 p 的依赖**只落在低 513bit**；泄漏出来的那 385bit 数字**整段位于"由 P_1 完全可预测"的区域**
（只多泄露一次 mod-M 借位，≈1bit）。
**判据**：比较**窗口宽度 vs 未知量宽度** —— 窗口 `10^192 = 2^638` ≫ p 的 `2^512`，4 个窗口在 p 空间里的交集宽 ~2^636，
**恒为空约束（0 信息）**。别只看"泄漏位数 > 未知位数"就以为够了。

**② `v = offset_B`（T=1 的加法差分）太弱**
同一思路取 `T=1` 得 `int(payload_B) = int(payload_A) + K`，也是精确关系 —— 但两串 ASCII 数字**逐字节差值极小**
（多为 0~±9），每位候选 ~6 个 ⇒ ~6^500 量级。
实测：`diag_t.log` 中 `T=1 TRUE hypothesis: sols=86447 nodes=2000001 capped=True`（200 万节点仍未收敛）；
独立线记录「DFS 2 秒出 13.5 万解」（`INDEPENDENT-LINE-NOTES.md` §3）。
**必须用乘法化的 T（§4 的间隔判据）才能把搜索变确定性。**

**③ 两个 root 同时已知 ⟺ 分解 N**
要 `root_i = r_i`、`root_j = r_j` 同时已知，需 `r_i³ − r_j³ ≡ o_j − o_i (mod N)`；
在给定一个 `r_i` 时求 `r_j` 就是**在 Z_N 里开立方**，与分解 N 等价。
推论：单次连接里我们**只能**让一个 root 已知 —— 这也是为什么必须靠"一个已知 root + payload 结构"去够到**第二个** payload。

**④ 只还原一个 payload 不够**：单 share 给的是 `P_A = p + a`、`Q_A = q + b` 两条方程、四个未知（p,q 512bit；a,b 1024bit），
唯一的额外约束 `p·q = n` 无法把 a、b 钉死 ⇒ 信息量不足（与 §2.1 同一件事的另一种说法）。

---

## 7. 双线交叉验证 + 可复用手法

**交叉验证（同一 flag 的两条独立路径）**
1. 主线（本 WP 的执行线）：真机单连接 → 还原两 payload → `sha256` 双向一致 + `p·q == n` → flag（§5 前三行）。
2. 主线离线重算：`ds/verify_ds.py` 只用落盘回显 + 因子重算，`ds/verify_ds.log` 逐字：
   `INDEPENDENT DECRYPT -> b'susctf{wHaa@aat_C4n-11III1lILcg_d0_8f751}'`。
3. 第二条 agent 线（`271-RSA_squared_2/INDEPENDENT-LINE-NOTES.md`，本机离线）在自己的实现上复算**主线的原始远程回显**
   `ds/remote_transcript_ds_T25.txt`，得到**逐字同一 flag**，且 p/q 与 `ds/flag_ds.json` 完全一致 —— 该文件 §4「独立验证链（三重）」原文：
   > `| **本线离线复算** | 在主线原始远程回显 ds\remote_transcript_ds_T25.txt 上用自己的实现复算 → 逐字同一 flag，p/q 与 ds\flag_ds.json **完全一致** |`
   其 §1 还独立给出了同一套参数判据（间隔表：25 → ✅ 真机 3439 节点；51 → ❌ 334 秒爆炸），与 §4 实测一致。
   （说明：任务书里提到的 `[xcheck]` 标记行在落盘文件中**并不存在**，本 WP 因此只引用该文件 §4 的实际原文。）

**可复用手法（一般化 —— 见到同类掩码题可直接套）**
1. **用输入自由度把"搜索"变成"确定性"**：只要协议允许我们选一个会喂进模幂/派生式的值（此题的 `v`），就先问
   「能不能让未知的派生量**精确等于我选的常量**」。这里因为 `e = 3` 且 `3d ≡ 1 (mod λ)`，`v = o_i + T³` 直接把
   `root_i = (v−o_i)^d` 钉成 `T`。副作用：掩码递推从"未知乘法器"变成"已知系数的整数关系"。
2. **已知一个恒定字节 ⇒ 锁定 mod-256 同余类**：payload 末字节恒为 `\n`（=10）、或任何固定分隔符，都能在 `mod 256`
   下唯一解出未知的 `mod N` 回绕数 `k`（N 奇 ⇒ 2 可逆）：`k ≡ N⁻¹·(b_末 − T·b_末 − data_B + T·data_A + c2)`。
   搜索空间从 `T+1` 掉到 `(T+1)/256`。任何"LCG/仿射掩码 + 固定版式明文"的题都能用。
3. **把乘数 T 当成可设计的参数**：需要「每个窗口最多命中一个像」这类*分离性*条件时，先算
   `{T·x mod 2^k}` 的间隔表再开跑（本题 `min gap ≥ 10`）。T 选错不是慢一点，而是 `2^650` 爆炸。
4. **服务端给的哈希是"唯一性判据"，不是"搜索判据"**：先用结构把候选压到个位数/百位数，再用 `sha256` 收尸；
   反过来（先哈希后搜索）在指数空间里必死。
5. **两条线各自独立复算**：本轮 3 条路径（真机执行 / 主线离线重算 / 第二条线在主线回显上复算）互不共享代码，
   三条都得到同一 flag —— 这类"结构化解密"题建议固定做这一步，能立刻暴露"本地复刻与真机语义不一致"的假成功。

**落盘总览**：`exp/seusus-ctf/271-RSA_squared_2/`
（主证据 `ds/`：`remote_transcript_ds_T25.txt`、`remote_run_ds_T25.log`、`flag_ds.*`、`verify_ds.*`、`attack_t_frozen.py`；
本地复现 `ds/gen_ds.py`、`ds/trans_ds.txt`、`ds/truth_ds.json`、`ds/solve_local.py`、`ds/local_server.py`、`ds/run_remote.py`；
参数判据 `my_robust_test.log`、`robust_test.py`；旁线 `INDEPENDENT-LINE-NOTES.md`）。
