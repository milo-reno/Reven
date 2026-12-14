# broken_ihdr · Misc / 图片取证 Writeup

> 状态：SOLVED
> flag：`LHFLAG{IHDR_CRC_3E8C7A9D}`

## 一、结论先行

- **flag**：`LHFLAG{IHDR_CRC_3E8C7A9D}`
- **考点**：PNG 的 IHDR 尺寸字段被篡改，但**没同步改 CRC**；被篡改的尺寸与真实像素流长度矛盾，需要用「解压长度约束 + 未更新的原始 CRC」反解出真实尺寸，重建后读出 flag。考的是 PNG chunk 结构与 CRC 作为不变量的用法。
- **关键一步**：用 IDAT 解压长度 `L=1277360` 建立约束 `h*(1+3w)=L`，再把候选尺寸代回 IHDR CRC，唯一命中 `760x560` —— 而文件里存的 IHDR CRC 恰好就是 760x560 的正确 CRC，直接当校验锚点。
- **环境**：系统 `python3`（`zlib` / `struct` / `PIL`）、`tesseract 5.5.0`。按 `tools/TOOLS.md` 核对：`tesseract` 见工具清单；`PIL` 属系统 python3 自带库。全程未用 `py`（= `tools/venv/bin/python`）—— 本任务不需要 pwntools/z3/Crypto 类库。

## 二、题面

题目原文（记录缺失）：留档里**只有**黑板的 Goal 描述，没有原始题面文本文件。

- 黑板 Goal `g001`：`修好损坏的 PNG，取出隐藏的 flag（格式 LHFLAG{...}）`
- 附件：`broken_ihdr.png`，大小 `178510` 字节，MD5 `6437323aac073a338d61dac035732568`
- `file` 输出：

```
broken_ihdr.png: PNG image data, 474 x 379, 8-bit/color RGB, non-interlaced
```

图片内容为《功夫熊猫》主题插画（Po/虎妞/灵鹤/猴王/螳螂/师父），底部带一个文本框区域 —— 该区域在「损坏尺寸」下被裁掉。

> 注：以上为对附件的直接观察，非黑板记录。

## 三、解题过程

按黑板 Fact 顺序：`f001 → f002 → f003`。

### Step 1：逐 chunk 校验 CRC，定位被篡改的 chunk

**做了什么**

```bash
cd /mnt/d/AI/pi-lab/work/broken_ihdr
python3 walk.py
```

**看到什么**（原始输出）

```
文件大小: 178510
[0] IHDR  off=0x000008 len=      13 crc=0x7cfb886d 算得=0xfac6ddb3 ✗ CRC不符
      IHDR: w=474 h=379 bitdepth=8 colortype=2 interlace=0
      IHDR 原始数据 hex: 000001da0000017b0802000000
[1] IDAT  off=0x000021 len=   65536 crc=0xb7786e57 算得=0xb7786e57 ✓
[2] IDAT  off=0x01002d len=   65536 crc=0xf185ac3b 算得=0xf185ac3b ✓
[3] IDAT  off=0x020039 len=   47357 crc=0xda0deabc 算得=0xda0deabc ✓
[4] IEND  off=0x02b942 len=       0 crc=0xae426082 算得=0xae426082 ✓
```

**得出什么** ← 对应黑板上的 `f001`

> f001 [verified] IHDR CRC=0x7cfb886d 与算得 0xfac6ddb3 不符；3 个 IDAT 与 IEND 的 CRC 全部正确 → 只改了 IHDR 字段，存的 0x7cfb886d 是原始正确 CRC

**为什么这一步成立**：全文件只有 `IHDR` 一个 chunk 的存储 CRC 与重算值不等，其余（3×IDAT + IEND）全部一致 —— 说明篡改面被精确限定在 IHDR；而「存储的 CRC」并未随被改的 IHDR 数据一起更新，因此它反而保留了**原始 IHDR 的正确 CRC**：`0x7cfb886d`。这是一个可直接用于反解的校验锚点。

### Step 2：用解压长度约束 + CRC 反解真实尺寸

**做了什么**

```bash
# 在 /tmp 副本目录里跑，避免覆盖留档中的 fixed.png
python3 solve.py
```

`solve.py` 逻辑：收集全部 IDAT → `zlib.decompress` 得原始像素流长度 `L`；对 `L` 的每个因子 `k`，只保留满足 `k ≡ 1 (mod 3)` 的（RGB 每行 = 1 字节 filter + 3 字节/像素），得 `w=(k-1)/3`、`h=L/k`；把候选 `(w,h)` 连同固定的 `depth=8/type=2/interlace=0` 重算 IHDR CRC，与锚点 `0x7cfb886d` 对比。

**看到什么**（原始输出）

```
解压后原始数据长度 L = 1277360
目标 IHDR CRC = 0x7cfb886d

候选 (w, h) —— 约束来自解压长度：
  w=212893 h=2       CRC=0x0178243d
  w=1      h=319340  CRC=0xfddc320c
  w=85157  h=5       CRC=0xeca27c24
  w=2      h=182480  CRC=0x1ff5f1c6
  w=53223  h=8       CRC=0xbfd5a796
  w=3      h=127736  CRC=0x9954e05c
  w=30413  h=14      CRC=0x15359794
  w=5      h=79835   CRC=0x8b5757af
  w=21289  h=20      CRC=0x7eba38f7
  w=9      h=45620   CRC=0x60fddbbd
  w=12165  h=35      CRC=0x20992589
  w=13     h=31934   CRC=0x4a1fa8af
  w=7603   h=56      CRC=0x5c63d773
  w=23     h=18248   CRC=0x133cb222
  w=5322   h=80      CRC=0xc9d5ca93
  w=37     h=11405   CRC=0xb7ae773f
  w=3041   h=140     CRC=0x269adeed
  w=93     h=4562    CRC=0x665ccce3
  w=760    h=560     CRC=0x7cfb886d  ← ★ CRC 命中！

★ 原始尺寸：760 x 560   （文件里现在是 474 x 379）
✓ 已写出 fixed.png
```

**独立复核**（我重跑了几何/CRC 算式，与上面结论一致）：

```
L = 1277360
  h*(1+3w) for 474x379 = 539317  match=False
  h*(1+3w) for 760x560 = 1277360  match=True
CRC(IHDR, 760x560) = 0x7cfb886d
文件里存的 IHDR CRC  = 0x7cfb886d
```

**得出什么** ← 对应黑板上的 `f002`

> f002 [verified] 解压 IDAT 得原始像素流长度 L=1277360，约束 h*(1+3w)=L；结合 CRC 反解唯一命中原始尺寸 760x560（文件里被改成 474x379，即裁掉了右侧与下侧）

**为什么这一步成立**：在全部满足 `k≡1 (mod 3)` 的候选里，只有 `760x560` 的 IHDR CRC 等于文件里存储的那个「未更新」的 CRC `0x7cfb886d` —— 唯一命中，且它与解压长度约束 `560*(1+3*760)=1277360` 完全吻合。文件声明的 `474x379` 只对应 `539317` 字节，远小于真实 `L`，所以解码器只吃到了顶部一条，右侧与下侧（含底部 flag 文本框）被裁掉。

`fixed.png` 重建方式：把 IHDR 数据（`0x10:0x10+13`）改回 `760x560`，并把其 CRC（`0x1D:0x21`）写为正确值。

### Step 3：重建图像，OCR 读出 flag

**做了什么**

```bash
cd /mnt/d/AI/pi-lab/work/broken_ihdr
file fixed.png
tesseract fixed.png stdout           # 默认 psm=3
```

**看到什么**（原始输出）

```
fixed.png:       PNG image data, 760 x 560, 8-bit/color RGB, non-interlaced
```

```
IHDR repaired! The hidden flag is:
LHFLAG{IHDR_CRC_3E8C7A9D}
```

**直接看图复核**：将 `fixed.png` 作为图片打开，底部文本框逐字显示 `IHDR repaired! The hidden flag is:` 与 `LHFLAG{IHDR_CRC_3E8C7A9D}`，与 OCR 输出一致。

**得出什么** ← 对应黑板上的 `f003`

> f003 [verified] 重建 fixed.png（760x560）后图像可读，底部文本框显示 flag：LHFLAG{IHDR_CRC_3E8C7A9D}

**为什么这一步成立**：修复尺寸后 `file` 显示 `760x560`，底部被裁掉的文本框完整出现，OCR（psm=3）与肉眼读图两种独立方式给出**同一串**字符，且与 `f003` 逐字一致。

**重建可复现性校验**：

```bash
md5sum fixed.png /mnt/d/AI/pi-lab/work/broken_ihdr/fixed.png
cb0433654adddf75cbcc1919bfe0f333  fixed.png
cb0433654adddf75cbcc1919bfe0f333  /mnt/d/AI/pi-lab/work/broken_ihdr/fixed.png
```

重跑 `solve.py` 生成的 `fixed.png` 与留档中的 `fixed.png` MD5 完全相同 —— 重建过程确定、可复现。

## 四、走不通的路

| 试了什么 | 为什么不行 | 怎么发现的 |
|---|---|---|
| （本次记录缺失） | — | — |

**说明**：黑板 `fgs show` / `fgs log` 中**没有记录任何被放弃的尝试**（log 只有 `goal.set → fact.add×3 → relate×3 → solved → reason.checkpoint`，无被证伪的路线）。按铁律不编造「走不通的路」。

**一处复现差异（如实记录，非失败路线）**：`f003` 的 provenance 写的是「`tesseract psm=7` 单行模式 + 字符白名单，逐字复现」。我按其原样重跑 `psm=7`（全图与底部裁切各一次）**未能**复现出干净结果：

```
# tesseract fixed.png stdout --psm 7
LH : : S — }
# tesseract fixed.png stdout --psm 7 -c tessedit_char_whitelist='LHFLAG{}0123456789ABCDEF_'
LH _ }
# 裁切底部 banner 后 --psm=7
LHF LAGE. GRE BERG 7A9D}
```

改用**默认 `psm=3`（整页）** 则逐字得到正确 flag（见 Step 3）。因此 flag **三重确认**：默认 psm=3 OCR + 肉眼看图 + 与 `f003` 逐字一致；仅 provenance 里标的 `psm=7` 参数细节与我这次复现不符。

## 五、可复用手法

- **这题专用**：PNG 图片取证 —— 「`IHDR` 尺寸被篡改、CRC 未同步」的修复流程（Step 1→3）。
- **通用**：
  - **CRC 当不变量**：任何带校验字段、且篡改时「只改了数据没改校验」的格式，未更新的校验值就是原始正确值，可直接当反解锚点。
  - **结构自洽约束**：先找格式内部能闭合的等式（此题为 `h*(1+3w)=L`，`L` 由 IDAT 解压得到），在满足约束的候选里用另一独立校验（CRC）收窄到唯一解。

（可复用手法已蒸馏进 `docs/writeups/手法库.md`，见其中「PNG IHDR 尺寸篡改 + CRC 未更新」一条。）

## 六、证据与留档

- **黑板**：`board/projects/broken_ihdr/graph.json`（rev=10，`solved.by=f003`）
- **审计流水**：`fgs log broken_ihdr` → `board/projects/broken_ihdr/log.jsonl`
- **工作留档** `work/broken_ihdr/`：
  - `broken_ihdr.png`（附件，178510 B，MD5 `6437323aac073a338d61dac035732568`）
  - `walk.py` —— 逐 chunk 解析并校验 CRC（Step 1 证据来源）
  - `solve.py` —— 解压 IDAT、因子枚举 + CRC 反解尺寸、重建 `fixed.png`（Step 2 证据来源）
  - `fixed.png` —— 重建产物，760x560，MD5 `cb0433654adddf75cbcc1919bfe0f333`（Step 3 证据来源）

## 七、时间线

摘自 `fgs log broken_ihdr`（UTC）：

| 时间 | 事件 |
|---|---|
| 2026-09-28T07:01:15+00:00 | `goal.set` g001：修好损坏的 PNG，取出 flag |
| 2026-09-28T07:02:35+00:00 | `fact.add` f001 [verified]（Step 1，walk.py 定位 IHDR CRC 不符） |
| 2026-09-28T07:02:36+00:00 | `fact.add` f002 [verified]（Step 2，解压长度 + CRC 反解 760x560） |
| 2026-09-28T07:02:36+00:00 | `fact.add` f003 [verified]（Step 3，重建图 OCR 得 flag）→ `relate` ×3 → **`solved`** |
| 2026-09-28T07:02:44+00:00 | `reason.checkpoint`（facts=3, hints=0, open_intents=false） |

从建图到 solved：约 **1 分 21 秒**，单轮打通，无转向记录。
