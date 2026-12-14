# 命运石之门 — 解题 Writeup

## 题目与已知条件

- **题目名称**：命运石之门（平台标识 `0xgame-ssh-timeline`，类型：crypto）
- **授权目标**：`nc1.ctfplus.cn:14389`（TCP 服务）—— 来源：图上 `f002` 正文「nc1.ctfplus.cn:14389 服务端逐字回显」。平台题面原文**记录缺失**（见文末缺口清单 ①）
- **题面**：**记录缺失**（主会话对话未留档）。留档里的附件 `1.048596` 是本题给选手的数据面板，逐字如下：

```text
####*####*####*####Game Start####*####*####*####
# '#' for conditions
# '@' for questions
####@####
# c1=aes_cbc_encode(password,iv,m1)
# c1.encode('base64')=78k8daGvSR3MgT/oq6f/ysaYJTIPJGwgHmPkyiUmZbe+fekHTMi0iw8lEC8jOtBVI+nNiJtIXgOi
xXibyYXBNJys8Cx350Be7noECiSlvzx5ScG7smEQ+Lu2k2ehSo0xnN3nsyXY0gxQOXiTzjkFdD2Z
soKbxGLTHCaRyeTtm2Sl2W0xeslLN/6Ro7ANlL0eUciX9zVp21ps6cIjjEZvU6cl0nByaOr2Wo+Y
uwtgVlGfNfYs7HURVjoxU2W0DKHzqQd6FdplZrRFRaRCA6sp2TYizKWCs97Mv+dWmJ90XgF6BRgy
kV49XT6FyZEvDDLuZEKPtjrVKqrgfulLx7rFsQ==
# m1.encode('base64')=eUZRY2Q4Zjhzc31Mbi1LQmZLMzZ5V3hHdjh3SjNBMWw1OWVoZEFXa194Si1rZUlCZmtSVVlJa29i
ak9Ba0NtZGl9TH1SSEtuU2ZwcjJPQ0xrcE9Bbn1YfVNJWE05bFI5SklyYzN2R3JuQzFLa0RrR2lR
azN3Z19pUER2ekgzbEdxWS10czI1ejJjQnFRNnBnSG1WaUswRjBMSkN5eUV3Z3p7R0lmWHY4VV9p
LWhrRGxWTEJ5SHNGYTY3cmhua3dpUFZTTHI3YnhFenJBS29ELXVZX31pUkpCOUw3M2R4SmgzVzhS
dG5RaGs2UFpwMGszVWNHb09qejJ5RFhqUVNCWQ==
# m2=aes_cbc_decode(password,iv,c2)
# m2[8]=U
# m2[30]=l
# m2[41]=2
# m2[63]=z
# m2[67]=s
# m2[91]=K
# m2[104]=g
# m2[122]=Z
# m2[143]=4
```

（同内容副本另有两份：`work/intake/1791707039953-1.048596`、`work/intake/1791707045423-1.048596`）

服务端交互提示符为 `c2.encode('base64')=`（`work/0xgame-ssh-timeline/evidence.txt` 记录）。

- **附件**：
  - `1.048596` → 留档 `work/intake/1791713448041-1.048596`（题目数据面板：c1 / m1 + 条件表；文件名 `1.048596` 为《命运石之门》世界线数 —— WP 写手注，非解题结论）
  - `时间线.py` → 留档 `work/intake/1791713450318-时间线.py`（**服务端校验脚本**；等价副本 `1791707038795-时间线.py`、`1791707046586-时间线.py`、`1791713556726-时间线.py`）
  - `file` 输出 / 字节数 / md5：**记录缺失**（留档目录无 manifest；本 WP 代理工具集无 shell，未补测 —— 缺口 ④）
- **服务端结构**（`时间线.py` 逻辑，逐字见下节）：
  1. `input("c2.encode('base64')=")` 读一行；
  2. `b64decode(..., validate=True)` 且 `len(c2) == 256`，否则抛异常；
  3. `m2 = AES-CBC(KEY, IV).decrypt(c2)`；
  4. `m2` 的 9 个位置全部命中条件才 `from secret import flag; print(flag)`；
  5. 任何异常 → `print("失败了失败了失败了...")`。
- **Flag 格式**：`0xGame{...}`

## 关键事实（附件/初始盘点）

| 观察 | 值 |
|---|---|
| 目标 | `nc1.ctfplus.cn:14389` |
| 算法 | AES-CBC；KEY、IV 各 16 字节，**硬编码在发给选手的校验脚本《时间线.py》里** |
| KEY | `185608cdb3409b141aa6812757d41cc9` |
| IV | `2d1aed23dff9f1f2e30836642237a752` |
| 提示对 | `c1 = AES-CBC(KEY, IV).encrypt(m1)`；c1 / m1 各 256 字节（base64 各 344 字符，尾部 `==`） |
| 待提交 | `c2`：256 字节密文的一行 base64 |
| 条件（`m2 = decrypt(c2)`） | `8→U(85) 30→l(108) 41→2(50) 63→z(122) 67→s(115) 91→K(75) 104→g(103) 122→Z(90) 143→4(52)` |
| 条件块分布（核对） | 9 个条件落在第 0..8 个 16 字节块、**每块恰 1 个**（WP 写手按位置算得） |
| m1 前 48 字节（核对） | `yFQcd8f8ss}Ln-KBfK36yWxGv8wJ3A1l59ehdAWk_xJ-keIB`（由附件 base64 解出）；其中 `m1[8] = 's'`(0x73) ≠ 目标 `'U'`(0x55) |
| 失败文案 | `失败了失败了失败了...` |

`时间线.py` 逐字：

```python
from Crypto.Cipher import AES
from base64 import b64decode

KEY = bytes.fromhex("185608cdb3409b141aa6812757d41cc9")
IV = bytes.fromhex("2d1aed23dff9f1f2e30836642237a752")

conditions = {
    8: 85,
    30: 108,
    41: 50,
    63: 122,
    67: 115,
    91: 75,
    104: 103,
    122: 90,
    143: 52,
}

try:
    c2 = b64decode(
        input("c2.encode('base64')=").strip(),
        validate=True
    )

    if len(c2) != 256:
        raise ValueError

    m2 = AES.new(
        KEY,
        AES.MODE_CBC,
        IV
    ).decrypt(c2)

    if not all(
        m2[pos] == value
        for pos, value in conditions.items()
    ):
        raise ValueError

    from secret import flag
    print(flag)

except Exception:
    print("失败了失败了失败了...")
```

> 条件位置与 ASCII 值一一对应：`U`=85、`l`=108、`2`=50、`z`=122、`s`=115、`K`=75、`g`=103、`Z`=90、`4`=52 —— 附件面板的 `# m2[..]=..` 与脚本里的 `conditions` 字典完全一致（两处交叉核对通过）。

## 关键假设（可证伪）

1. **附件里的 KEY/IV 就是服务端实际使用的密钥** —— **证实**。图上 `f001` 正文自述「附件 KEY/IV 正确性由 `decrypt(c1)==m1` 本地确认」；随后服务端对按该 KEY/IV 构造的 c2 回显 flag（`f002`），从结果侧再证一次。
2. **必须「逆解」c1/c2 才能作答** —— **证伪**。条件只约束 `decrypt(c2)` 的 9 个字节，且 KEY/IV 已知：任取一个满足条件的明文重新加密，就是合法 c2 —— 全程不需要解任何密文。（依据：`时间线.py` 的校验逻辑 + `evidence.txt` 注释所述的构造方式）
3. **`solve.py` 里的两条路线（选明文 `M1` / 位翻转 `M2`）任取其一即可** —— **证伪（对 `M2`）**。WP 写手按附件逐字节核对：`m1[8]='s'` 而目标是 `'U'`，位置 8 属第 0 块，`P0 = D(C0) ⊕ IV`，靠翻密文改不到它（`solve.py` 的 `flip_pos()` 对 `p<16` 也直接跳过）；并且单字节翻转会把**前**一整个块打乱，而 9 个条件恰好占满第 0..8 块 —— 翻一处坏一处。所以 `M2` 路线对本输入必然 `flip ok: False`，被平台接受的应当是 `M1`（与 `evidence.txt` 的注释「条件位置写入 85,108,50,122,115,75,103,90,52」一致）。
4. **服务端只查长度与 9 个位置，不做整体完整性/MAC 校验** —— **证实**。`时间线.py` 中不存在完整性校验；留档记录的成功构造是「256 个 `'A'` 里写入 9 个条件字节」这种其余字节全同的明文。

## 实际步骤与命令

> 留档只有：黑板流水（`fgs` 操作）、`solve.py`、`evidence.txt`；三步解题的**原始命令与终端输出未留档**（缺口 ②）。下面第 1、3 步为按留档重写的等价命令（标注），第 2 步是留档原文。

### 1. 本地自检：确认附件 KEY/IV 与 c1/m1 自洽

留档记录（图上 `f001` 正文）：`decrypt(c1) == m1` 本地成立。原始命令未留档，等价重写：

```bash
py - <<'PY'
from Crypto.Cipher import AES
from base64 import b64decode
KEY = bytes.fromhex("185608cdb3409b141aa6812757d41cc9")
IV  = bytes.fromhex("2d1aed23dff9f1f2e30836642237a752")
c1 = b64decode("78k8daGvSR3MgT/oq6f/ysaYJTIPJGwgHmPkyiUmZbe+fekHTMi0iw8lEC8jOtBVI+nNiJtIXgOi"
               "xXibyYXBNJys8Cx350Be7noECiSlvzx5ScG7smEQ+Lu2k2ehSo0xnN3nsyXY0gxQOXiTzjkFdD2Z"
               "soKbxGLTHCaRyeTtm2Sl2W0xeslLN/6Ro7ANlL0eUciX9zVp21ps6cIjjEZvU6cl0nByaOr2Wo+Y"
               "uwtgVlGfNfYs7HURVjoxU2W0DKHzqQd6FdplZrRFRaRCA6sp2TYizKWCs97Mv+dWmJ90XgF6BRgy"
               "kV49XT6FyZEvDDLuZEKPtjrVKqrgfulLx7rFsQ==")
m1 = b64decode("eUZRY2Q4Zjhzc31Mbi1LQmZLMzZ5V3hHdjh3SjNBMWw1OWVoZEFXa194Si1rZUlCZmtSVVlJa29i"
               "ak9Ba0NtZGl9TH1SSEtuU2ZwcjJPQ0xrcE9Bbn1YfVNJWE05bFI5SklyYzN2R3JuQzFLa0RrR2lR"
               "azN3Z19pUER2ekgzbEdxWS10czI1ejJjQnFRNnBnSG1WaUswRjBMSkN5eUV3Z3p7R0lmWHY4VV9p"
               "LWhrRGxWTEJ5SHNGYTY3cmhua3dpUFZTTHI3YnhFenJBS29ELXVZX31pUkpCOUw3M2R4SmgzVzhS"
               "dG5RaGs2UFpwMGszVWNHb09qejJ5RFhqUVNCWQ==")
print(AES.new(KEY, AES.MODE_CBC, IV).decrypt(c1) == m1)   # 预期: True
PY
```

### 2. 构造 c2 —— 留档脚本 `work/0xgame-ssh-timeline/solve.py` 逐字

```python
from Crypto.Cipher import AES
from base64 import b64encode, b64decode
KEY = bytes.fromhex("185608cdb3409b141aa6812757d41cc9")
IV = bytes.fromhex("2d1aed23dff9f1f2e30836642237a752")
conds = {8:85,30:108,41:50,63:122,67:115,91:75,104:103,122:90,143:52}
# method 1: plain chosen plaintext
m2 = bytearray(b'A'*256)
for p,v in conds.items(): m2[p]=v
c2 = AES.new(KEY, AES.MODE_CBC, IV).encrypt(bytes(m2))
print("M1:", b64encode(c2).decode())
# method 2: bit-flip original c1 in place (classic), m2 = flips applied to m1
c1 = b64decode("""78k8daGvSR3MgT/oq6f/ysaYJTIPJGwgHmPkyiUmZbe+fekHTMi0iw8lEC8jOtBVI+nNiJtIXgOi
xXibyYXBNJys8Cx350Be7noECiSlvzx5ScG7smEQ+Lu2k2ehSo0xnN3nsyXY0gxQOXiTzjkFdD2Z
soKbxGLTHCaRyeTtm2Sl2W0xeslLN/6Ro7ANlL0eUciX9zVp21ps6cIjjEZvU6cl0nByaOr2Wo+Y
uwtgVlGfNfYs7HURVjoxU2W0DKHzqQd6FdplZrRFRaRCA6sp2TYizKWCs97Mv+dWmJ90XgF6BRgy
kV49XT6FyZEvDDLuZEKPtjrVKqrgfulLx7rFsQ==""")
m1 = AES.new(KEY, AES.MODE_CBC, IV).decrypt(c1)
cc = bytearray(c1)
# to change plaintext byte at absolute position p: flip byte in block floor(p/16)-1 block (or IV if p<16)
def flip_pos(cipher, p, cur, want):
    if p < 16:
        # would need IV change; can't via ciphertext -> skip (no conds here)
        return False
    blk = p//16 - 1
    off = p%16
    cipher[blk*16+off] ^= cur ^ want
    return True
c1flip = bytearray(c1)
for p,v in conds.items():
    flip_pos(c1flip, p, m1[p], v)
m2b = AES.new(KEY, AES.MODE_CBC, IV).decrypt(bytes(c1flip))
ok = all(m2b[p]==v for p,v in conds.items())
print("flip ok:", ok)
print("M2:", b64encode(bytes(c1flip)).decode())
```

### 3. 远端提交 —— `work/0xgame-ssh-timeline/evidence.txt` 逐字

```text
$ py - <<'PY'   # 用附件 时间线.py 里的 KEY/IV 加密构造的 m2（条件位置写入 85,108,50,122,115,75,103,90,52）
PROMPT: c2.encode('base64')=
RESP: 0xGame{th15 15 my v1ct0ry}
PY
```

（证据文件是主会话整理的 PROMPT/RESP 片段，**实际提交的 c2 字符串本身未留档** —— 缺口 ③。）

## 利用过程（最终有效路线）

1. 从附件《时间线.py》取出 KEY/IV —— 本题的「白盒」入口（出题人把服务端密钥随校验脚本一起发给了选手）。
2. 本地自检：`AES-CBC(KEY,IV).decrypt(c1) == m1` 成立 → 确认 KEY/IV 与 c1/m1 自洽，可以放心用同一组密钥构造。
3. 构造 m2：`bytearray(b'A'*256)`，在 9 个条件位置写入目标字节；`c2 = AES-CBC(KEY,IV).encrypt(m2)`；base64 成一行。
4. 连 `nc1.ctfplus.cn:14389`，在提示符 `c2.encode('base64')=` 后提交 c2 → 服务端 9 个条件全过，走 `print(flag)` 分支 → 回显 `0xGame{th15 15 my v1ct0ry}`。

> 本地自检（先本地后远端）：本题的「已知值验证」就是第 2 步 —— 用附件给的 c1/m1 对验密钥自洽（图上 `f001` 记录其成立）；构造完 c2 后再本地解一遍、确认 9 个条件全中，才去远端提交。这两步的原始输出未留档（缺口 ②），远端回显是唯一留存的结果证据。

## 失败与调整

> 留档只记录了最终成功路径（图上 `no_lanes_reason`：单题 crypto，3 步直接坐实「本地验密钥→构造→远程回显」），**没有任何失败尝试被留档**（缺口 ⑤）。下表前两行是 WP 写手按附件静态核对出的两个坑，来源逐条标注。

| 尝试 | 结果 | 原因 |
|---|---|---|
| `solve.py` 的位翻转路线（`M2`：直接拿 c1 翻密文位） | **对本输入必然不可行**（WP 写手按附件核对） | ① 位置 8 的条件在第 0 块（`P0 = D(C0) ⊕ IV`），翻密文改不到，只能改 IV，`flip_pos()` 对 `p<16` 也直接跳过；② 翻 `C_{b-1}` 会把第 `b-1` 块明文整体打乱，而 9 个条件恰好占满第 0..8 块 → 翻一处坏一处；`m1[8]='s'≠'U'` 进一步排除「原明文恰好已满足」的可能。所以 `flip ok` 必为 `False` |
| 图上 repro 的字面命令 `py solve.py \| nc nc1.ctfplus.cn 14389` | **不建议照抄**（WP 写手静态核对） | 留档 `solve.py` 会先打印 `M1: …` / `flip ok: …` / `M2: …` 三行；直接管道会把 `M1: ` 前缀一起发给服务端，`b64decode(validate=True)` 会立刻报错。正确做法：取 `M1:` 后面的**纯 base64** 再粘贴给提示符 |
| （留档未记录其它失败与调整） | — | 缺口 ⑤ |

## 原理与修复建议

- **原理**：AES-CBC 只提供机密性，不提供完整性；本题把「解密后 9 个字节的形状」当作验证条件，而解密所需的 KEY/IV 又随校验脚本`时间线.py` 一起发给了选手 —— 验证条件随即形同虚设（选手可以任意构造明文再加密）。
- **修复**（若把该服务当真实系统看）：① 根因是**密钥与选手端物料不分离**，服务端密钥不得出现在任何下发文件里；② 需要「正确性验证」时改用带密钥的完整性机制（HMAC / AES-GCM），而不是裸 CBC + 明文形状条件；③ 若是「挑战–应答」，应答应基于**服务端秘密**（如 `HMAC(secret, nonce)`）而不是让选手构造任意密文；④ 校验分支的报错文案避免区分解密失败/条件不符（本题统一 `失败了失败了失败了...`，这一点做对了）。

## 证据与产物路径

- `work/0xgame-ssh-timeline/evidence.txt` — **平台回显逐字证据**（PROMPT/RESP 两行）
- `work/0xgame-ssh-timeline/solve.py` — 构造脚本（选明文 `M1` + 位翻转 `M2` 两路线）
- `work/intake/1791713448041-1.048596` — 附件原件（数据面板；副本 `1791707039953-`、`1791707045423-`）
- `work/intake/1791713450318-时间线.py` — 附件原件（服务端校验脚本；副本 `1791707038795-`、`1791707046586-`、`1791713556726-`）
- `board/projects/0xgame-ssh-timeline/` — 黑板（`g001` 目标 · `f001` inferred→被 `f002` supersede · `f002` verified + `satisfies→g001` · `confirmed`）

### 留档缺口（记录缺失清单，共 6 处）

1. 平台题面原文未留档（目标地址仅见于图上 `f002` 正文）。
2. 三步解题的原始命令与终端输出未留档（只有 `fgs` 流水 + 脚本 + evidence 片段）。
3. 实际提交的 c2 base64 字符串未留档（`evidence.txt` 只有 PROMPT/RESP）。
4. 附件元数据（`file` 输出 / 字节数 / md5）未留档（本 WP 代理无 shell，未补测）。
5. 失败尝试未留档（上表前两行为 WP 写手静态核对补做）。
6. `1.048596` 的身份（平台题面面板 vs 服务端 banner 文本）留档未标明。

## 结果与验证方法

1. **本地自检**：`py work/0xgame-ssh-timeline/solve.py` → 打印 `M1: <b64>`（`flip ok: False` 属预期，见上表）；另用附件 c1/m1 对验 `decrypt(c1)==m1` 应为 `True`（图上 `f001` 记录其成立）。
2. **远端取旗**：`nc nc1.ctfplus.cn 14389` → 在 `c2.encode('base64')=` 后粘贴 `M1:` 后面的 base64 串 → 服务端回显 flag。
3. **取证**：回显与 `work/0xgame-ssh-timeline/evidence.txt` 逐字一致；`f002` 在图上 `verified_by=verbatim`（`log.jsonl` 有对应 `fact.verify`）；operator `confirmed`：`flag正确（平台提交确认）`。

## exp

```bash
#!/usr/bin/env bash
# 保存路径：work/0xgame-ssh-timeline/exp.sh（本文件为留档整理版；WP 代理无 shell，未重跑 —— 运行时以实测为准）
# 一句话：用附件《时间线.py》自带的 KEY/IV，把「条件位置写入目标字节的 256B 明文」加密成 c2，提交取 flag
set -e
cd "$(dirname "$0")"

# 1) 本地自检 + 生成 c2（选明文路线）
C2=$(py - <<'PY'
from Crypto.Cipher import AES
from base64 import b64encode, b64decode

KEY = bytes.fromhex("185608cdb3409b141aa6812757d41cc9")
IV  = bytes.fromhex("2d1aed23dff9f1f2e30836642237a752")

C1 = ("78k8daGvSR3MgT/oq6f/ysaYJTIPJGwgHmPkyiUmZbe+fekHTMi0iw8lEC8jOtBVI+nNiJtIXgOi"
      "xXibyYXBNJys8Cx350Be7noECiSlvzx5ScG7smEQ+Lu2k2ehSo0xnN3nsyXY0gxQOXiTzjkFdD2Z"
      "soKbxGLTHCaRyeTtm2Sl2W0xeslLN/6Ro7ANlL0eUciX9zVp21ps6cIjjEZvU6cl0nByaOr2Wo+Y"
      "uwtgVlGfNfYs7HURVjoxU2W0DKHzqQd6FdplZrRFRaRCA6sp2TYizKWCs97Mv+dWmJ90XgF6BRgy"
      "kV49XT6FyZEvDDLuZEKPtjrVKqrgfulLx7rFsQ==")
M1 = ("eUZRY2Q4Zjhzc31Mbi1LQmZLMzZ5V3hHdjh3SjNBMWw1OWVoZEFXa194Si1rZUlCZmtSVVlJa29i"
      "ak9Ba0NtZGl9TH1SSEtuU2ZwcjJPQ0xrcE9Bbn1YfVNJWE05bFI5SklyYzN2R3JuQzFLa0RrR2lR"
      "azN3Z19pUER2ekgzbEdxWS10czI1ejJjQnFRNnBnSG1WaUswRjBMSkN5eUV3Z3p7R0lmWHY4VV9p"
      "LWhrRGxWTEJ5SHNGYTY3cmhua3dpUFZTTHI3YnhFenJBS29ELXVZX31pUkpCOUw3M2R4SmgzVzhS"
      "dG5RaGs2UFpwMGszVWNHb09qejJ5RFhqUVNCWQ==")

# ① 本地自检：附件 KEY/IV 正确 ⟺ decrypt(c1) == m1（图上 f001 记录的自检，这里可重放）
assert len(b64decode(C1)) == 256 and len(b64decode(M1)) == 256, "c1/m1 长度先对不上，检查是否抄漏 base64"
assert AES.new(KEY, AES.MODE_CBC, IV).decrypt(b64decode(C1)) == b64decode(M1), "KEY/IV 与 c1/m1 不自洽——停下核对，别继续"

# ② 构造满足 9 个位置条件的明文并加密
conds = {8: 85, 30: 108, 41: 50, 63: 122, 67: 115, 91: 75, 104: 103, 122: 90, 143: 52}
m2 = bytearray(b"A" * 256)
for p, v in conds.items():
    m2[p] = v
c2 = AES.new(KEY, AES.MODE_CBC, IV).encrypt(bytes(m2))

# ③ 交付前自检：自己解一遍，9 个条件必须全中
m2b = AES.new(KEY, AES.MODE_CBC, IV).decrypt(c2)
assert all(m2b[p] == v for p, v in conds.items())

print(b64encode(c2).decode())
PY
)
echo "c2=$C2"

# 2) 远端取旗：把 c2= 后面的串粘到提示符 c2.encode('base64')= 后回车
py - "$C2" <<'PY'
import socket, sys, time
c2 = sys.argv[1]
s = socket.create_connection(("nc1.ctfplus.cn", 14389), timeout=15)
s.settimeout(5)
buf = b""
try:
    while b"c2.encode('base64')=" not in buf:   # 服务端可能先打印数据面板，读到提示符为止
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
except socket.timeout:
    pass
print(buf.decode(errors="replace"))
s.sendall(c2.encode() + b"\n")
time.sleep(0.5)
print(s.recv(4096).decode(errors="replace"))   # 预期: 0xGame{th15 15 my v1ct0ry}
PY
```

> 注：留档与图上用的是 `py`（本机 Python 启动器习惯），WSL 里等价为 `python3`。本 exp 未在 WP 代理环境执行过（该代理无 shell），首发前请自行跑一遍自检断言。

## 最终 Flag

```
0xGame{th15 15 my v1ct0ry}
```

**验证方法**：向 `nc1.ctfplus.cn:14389` 提交满足 9 个条件的 c2，服务端走 `from secret import flag; print(flag)` 分支逐字回显 `0xGame{th15 15 my v1ct0ry}` —— 记录于 `work/0xgame-ssh-timeline/evidence.txt`；图上 `f002`（`verified_by=verbatim`）`satisfies→g001`，并由 operator `confirmed`（note：「flag正确（平台提交确认）」）。

**回执口径**：本题为单 flag 题且图上 `confirmed` + note 明确「平台提交确认」→ **平台已接受**。
