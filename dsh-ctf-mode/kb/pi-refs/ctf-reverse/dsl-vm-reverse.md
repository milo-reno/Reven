# 自研 JS 虚拟机 / 风控引擎逆向（DSL VM Reverse）

> **来源**：`reverse-skill` 仓库 `skills/reverse-engineering/dsl-vm-reverse/`（MIT License, Copyright (c) 2026 zhaoxuya520），
> 压缩重排为 CTF 口径；上游的 `field-journal/precedent-reverse.md` 授权自证块已剔除。

---

## 为什么单列一篇

「JS 里塞一个解释器」是近年 Web 题与反爬的主流保护（JSVMP）。它的难点**不是算法**，
而是**你不是在逆代码，你是在逆一台虚拟机**：指令集、常量表、栈模型全要自己 dump 出来。
硬啃 switch-case 是错的顺序 —— 先把**数据**（常量表 + 字节码）拿全，再离线推语义。

---

## 识别：什么时候该走这条线

| # | 特征 | 实例 |
|---|---|---|
| 1 | IIFE 开头 + 大量单字母变量 | `!function(){var U=void 0,y=parseInt,E0=Function,...}` |
| 2 | 有 `switch` 主循环、用**位运算拆字段** | `var aE = d[7] & 31; var O = d[7] >> 5 & 31;` |
| 3 | 大文件（500 KB+）但**零字节占比 < 1%** | 纯 JS，不是 WASM |
| 4 | 常量表索引调用 | `C[9][667]`、`W(C[index], null, ...)` |
| 5 | 单行压缩、变量名全被映射成数字常量 | 583 KB 压成一行 |

### 排除规则（别走错线）

| 条件 | 不是本篇 | 去哪 |
|---|---|---|
| 文件以 `\x00asm` 开头 | 标准 WASM 二进制 | `revkit wasm` + `artifact-routing.md` |
| 含 `Uint8Array([0,97,115,109])` 魔数 | WASM 嵌在 JS 里 | 先 dump 出 `.wasm` 再走 `artifact-routing.md` |
| 标准 webpack 打包（`(e,t,n)=>{...}`） | 普通前端混淆 | 本篇的「webpack 快速解包」小节 |
| 零字节占比 > 20% | WASM 二进制 | `artifact-routing.md` |

### 30 秒分诊脚本

```bash
py - <<'EOF'
p='target.js'; data=open(p,'rb').read()
head=data[:100]
print("magic:", head[:4])
print("零字节占比: %.1f%%" % (data.count(0)/len(data)*100))
if data[:4]==b'\x00asm': print("→ 标准 WASM")
elif data[:2]==b'!f':
    print("→ IIFE；单字母变量映射?", b'var U=void 0' in head or b'U=void 0,y=parseInt' in head)
EOF
```

---

## 指令编码（最常见的形态）

一条指令压成一个 32 位整数，字段用位域拆：

```
bit 0-4    : opcode        (0..31)
bit 5-9    : sub-operation (0..31)
bit 10-31  : operand / 立即数

解码：
  opcode = d[7] & 31
  subop  = d[7] >> 5 & 31
  operand= d[7] >> 10
```

> **判据**：一旦在 dispatcher 里看到 `& 31` / `>> 5 & 31` / `>> 10` 这种"上面取低位、下面取高位"的组合，
> 基本就是位域指令编码 —— **先去 dump 常量表和字节码数组**，不要再逐行读 case。

---

## 工作流（六阶段）

### Phase 1 · 文件分类（5 分钟）
用上面的分诊脚本。确认是 DSL VM 再往下。

### Phase 2 · 变量映射表（10 分钟）

解释器开头通常有一串 `var X = 数字`，是"数字 → 变量名"的映射表；把它 dump 成表，后面读代码快十倍：

```python
import re
s = open('target.js', errors='replace').read()
for name, val in re.findall(r'var\s+(\w+)\s*=\s*(\d+)', s[:2000]):
    print(f"  {name:4s} = {val:3d} (0x{int(val):02x})")
```

### Phase 3 · opcode 提取与分类（15 分钟）

```python
import re
s = open('target.js', errors='replace').read()
cases = re.findall(r'case\s+(\d+):', s)
uniq = sorted({int(c) for c in cases})
print(f"case 总数 {len(cases)}，唯一 opcode {len(uniq)} 个: {uniq}")
for op in uniq:
    i = s.find(f'case {op}:')
    snip = s[i:i+200]
    t = ('BRANCH' if 'd[7]=' in snip else
         'RETURN' if 'return' in snip else
         'CALL'   if 'W(C[' in snip else
         'ALLOC'  if 'new' in snip else
         'EXCEPTION' if ('try' in snip or 'catch' in snip) else 'ARITH/STORE')
    print(f"  opcode {op:2d}: {t}")
```

> ★ **分类只是起步，不是结论**。真正的语义要**离线跑**：把字节码喂给自己写的解释器/hook，
> 拿输入输出对反推每个 opcode 干了什么（比读 case 快得多）。

### Phase 4 · 常量表分析（30 分钟）

```python
refs = sorted({int(x) for x in re.findall(r'C\[9\]\[(\d+)\]', s)})
print(f"C[9] 引用 {len(refs)} 个，范围 {min(refs)}..{max(refs)}")
for r in refs[:20]:
    i = s.find(f'C[9][{r}]')
    ctx = ''.join(c if c.isprintable() else ' ' for c in s[max(0,i-50):i+80])
    print(f"  C[9][{r}] → {ctx}")
```

常量表里同时存三类东西，**要分开归类**：
- 函数参数描述（如 `["pc"]`）
- 字符串常量（**flag/密钥常在这里**）
- 函数索引（指向被 `W(...)` 调用的内置函数）

### Phase 5 · 导出函数追踪（1–2 小时）

典型路径：

```
1. 找注册调用（如 `AWSCInner.register()`）及其模块名/工厂函数
2. 找工厂返回对象 → 导出函数定义位置
3. 函数名不在 JS 里？ → 它存在 C[9] 常量表里，以字节码形式
4. 追调用链：
     _modules['fy'].getToken()
     → W(C[<函数索引>], null, ...)
     → DG() 解释器执行该指令序列
```

### Phase 6 · 运行时兜底（静态不够时）

造一个**最小兼容环境**，让 VM 自己跑起来，只喂它需要的全局对象：

```javascript
const fakeEnv = {
  AWSCInner: {
    _modules: {},
    register(name, moduleName, factory) { this._modules[moduleName] = factory(); }
  }
};
dslVmCode();                                   // 执行 VM 代码
const token = fakeEnv.AWSCInner._modules['fy'].getToken({});
```

**这是"喂入-截出"**：不关心 VM 内部，只拿它的输入输出对。用它验证静态推出来的语义。

---

## 判据与坑

- **别硬啃 opcode**：先把数据段（字节码数组、常量表）dump 出来离线推。在反汇编里追跳转是最慢的路。
- **别把"分类成 BRANCH/CALL"当成逆完了**：那只是分类，语义要靠输入输出对证明。
- **运行时要最小化**：只需补 VM 真正读到的全局项。判据是——**逐项加，加到能跑为止**，
  不要一次性把整个浏览器环境塞进去（会引入新失败，还找不到原因）。
  （同目录 `js-reverse-webpack.md` 里有"先 Hook 确认该项是否真参与校验，只补最小项"的完整口径。）
- **结论分级**：dump 出的常量表是**原始输出**；"opcode 8 是加法"是**推断值**；
  只有被输入输出对验证过的语义才是**已验证值**。
- 如果 VM 的**最终产出**只是一个 cookie/header 值，且只需要一次性 —— 可以先固化取一次，
  但要在结论里写明"这是运行时抓取，不是纯协议复现"（两者可信度不同）。

---

## webpack 快速解包（同篇顺带，解包后常直接看到算法）

```bash
# 1) 找 webpack 运行时的 chunk 映射表：在 bundle 里搜 "_modules" 或 "function(e,t,n){"
# 2) 用 w2 系工具或自己写脚本按 chunk id 抽出模块
npx webcrack target.js -o out/         # 有 node 环境时最省事
# 3) 解出来再搜 encrypt/sign/CryptoJS/AES/md5
grep -rniE "encrypt|decrypt|\bsign\b|CryptoJS|AES|md5|sha" out/ | head -30
```

对照：`dsl-vm-reverse.md`（本篇，自研 VM）｜`js-reverse-webpack.md`（前端签名/自动化补签）
