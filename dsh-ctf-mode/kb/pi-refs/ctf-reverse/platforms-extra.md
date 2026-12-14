# 平台与协议补充（macOS · 浏览器扩展 · 厚客户端 · Go/Rust · 自定义协议）

> **来源**：`reverse-skill` 仓库的五张短卡合并——`skills/macos-reverse/`、`skills/browser-extension-reverse/`、
> `skills/thick-client/`、`skills/go-rust-reverse/`、`skills/protocol-reverse/`
> （MIT License, Copyright (c) 2026 zhaoxuya520）。
> 五张卡正文各 40–90 行，合并成一篇避免 `references/` 碎片化；上游的 `ACTION REQUIRED` / `field-journal`
> 授权自证块与 `scripts/case-init.ps1` 已剔除；工具面按本机实况改写。

---

## 0. 先分诊（30 秒决定走哪一节）

```bash
file target                       # → Mach-O? ELF? PE? .crx? .app?
strings -n 8 target | head -40    # → Go buildid? rust_begin_unwind? Electron?
```

| 看到 | 走 |
|---|---|
| `Mach-O`、`.app`、`dylib` | §1 macOS |
| `.crx` / `.xpi` / `manifest.json` | §2 浏览器扩展 |
| Electron（`app.asar`）/ Qt / WinForms / WPF | §3 厚客户端 |
| `go.buildid`、`runtime.` 符号残留 | §4 Go |
| `rust_begin_unwind`、`core::panicking`、crate 路径 | §4 Rust |
| 自定义二进制帧 / Protobuf / WebSocket / MQTT | §5 协议 |

> 先看 `artifact-routing.md`：`.wasm`/`.dll(.NET)`/EVM 字节码在那篇有专门路由。

---

## 1. macOS / Mach-O

**本机限制**：WSL 里**没有** `codesign` / `otool` / `lldb` / `class-dump`。静态用 `file` + `strings` + `rabin2` +
`ida --decompile` 先看；签名与动态步骤要在真实 macOS 上做（或让操作者提供已 dump 的产物）。

### 顺序

```bash
file target && rabin2 -I target          # 架构（arm64/x86_64/universal）、entry
rabin2 -z target | head -50              # 字符串：XPC 服务名、TCC 相关 API、bundle id
rabin2 -i target | head -40              # LC_LOAD_dylib 依赖与 rpath（★ 是 dylib 劫持的入口）
```

```text
# 有 macOS 环境时再补：
codesign -dv --verbose=4 target           # 签名与 entitlements（★ 决定它能碰什么）
spctl -a -vv target 2>&1                  # 公证状态
otool -L target                           # 动态库依赖
class-dump / swift-demangle                # Objective-C / Swift 符号
```

**判据**：
- **entitlements 就是它的"能力画像"** —— 有 `com.apple.security.cs.disable-library-validation` 说明
  可以加载未签名 dylib（dylib 劫持的硬前提）；有 TCC 相关 entitlement 说明能碰隐私数据。
- Swift 符号被 `mangled`（`$s...`）→ `swift-demangle` 一遍再看；**别把 mangled 名当"混淆"**。

---

## 2. 浏览器扩展（crx / xpi）

```bash
unzip -o ext.crx -d ext/            # crx 就是 zip（新版可能有 Cr24 头，用 7z x 也行）
cat ext/manifest.json | head -40
```

### 三张必看的表

| 看什么 | 为什么 |
|---|---|
| `permissions` / `host_permissions` | ★ **过度权限就是发现**：`<all_urls>`、`webRequest`、`debugger`、`cookies` 同时出现 = 可读全站流量与凭据 |
| `background` / `service_worker` | MV3 是 `service_worker`（可能被 `importScripts` 拆散）；MV2 是常驻 `background` |
| `content_scripts.matches` + `world` | 注入哪些域；`MAIN` world 才能碰页面 JS 上下文 |

### 逻辑还原

```text
□ 从 background / service_worker 入口追：它监听什么消息（chrome.runtime.onMessage）
□ content script 与 background 之间传什么（消息名 + payload）
□ chrome.storage.local / IndexedDB / localStorage 里存了什么（★ 密钥/令牌常在这）
□ 有没有 webRequest.onBeforeRequest 改写请求 / 摘 cookie
□ 有没有把数据发到外部域（host_permissions 之外靠 fetch 也能发）
```

### 动态（有 Chrome 时）

```text
□ chrome://extensions 开开发者模式 → 加载已解压目录
□ 看扩展卡片上的 "Errors"（service worker 报错直接暴露逻辑）
□ DevTools → Application → Service Workers → inspect
□ 消息链路：在 background 的 onMessage 里下断点
```

> **CTF 场景**：扩展本身常常就是"题面"——flag 由扩展的算法算出/校验。此时按 §2 拿到源码即等于拿到题目，
> 算法还原走 `js-reverse-webpack.md`。

---

## 3. 厚客户端（Electron / Qt / .NET GUI / C/S）

### 建边界（先画图再动手）

```text
□ 进程树与子进程、伴生服务/驱动
□ 监听端口（本地是不是开了 127.0.0.1:xxxx 的管理接口 ★）与出站域名
□ 本地敏感路径：%APPDATA% / Keychain / 注册表 / ~/.config
```

### 本地攻击面（大体按这个顺序找）

| 面 | 具体看什么 |
|---|---|
| 配置与凭据 | 明文配置、硬编码密钥、`--debug` 开关、remember-me token 落盘 |
| DLL 劫持 / 库劫持 | 搜索顺序、缺失依赖（Procmon 类工具或 `ltrace`/`strace` 观察加载失败） |
| 本地数据库 | SQLite 文件权限、加密与否（Electron 常用 SQLite + 弱加密） |
| IPC | 命名管道 / 本地 socket **是否鉴权**、谁能连 |

### Electron 专项（最常见）

```bash
npx asar extract app.asar app_src/          # 或 7z x app.asar
grep -rn "nodeIntegration\|contextIsolation\|webPreferences" app_src/ | head
grep -rniE "http://|api[_-]?key|secret|token" app_src/ | head -20
```
判据：`nodeIntegration:true` + `contextIsolation:false` = 渲染进程能直接执行任意 JS，
配合 `openExternal` / 自定义协议 = 通常直接 RCE。

### 网络面

- 系统代理不一定吃 → 找应用**自定义 TLS/钉扎**（联合 `mobile`/`js` 方法学或 Frida）。
- **客户端隐藏的管理接口**：本地端口 + `Authorization` 头是客户端自己填的 → 抓包/改包即可越权。

### 逆向验证走哪条

```
.NET  → dotnet-reverse.md     原生 → tool-ida.md / tool-radare2.md
Electron/asar → asar 解包 + js-reverse-webpack.md
```

---

## 4. Go / Rust（去符号后用语言特征把名字捞回来）

### Go

```bash
file target && strings -n 6 target | grep -E "^go1\.|go\.buildid" | head
rabin2 -I target                          # 大二进制、大量静态链接
```

**核心**：Go 二进制**即使 strip 也留着 pclntab**（函数名表），所以"去符号"是假象：

| 工具 | 本机 | 用途 |
|---|---|---|
| `GoReSym` / `redress` | ✗ 本机没有 | 从 pclntab 恢复函数名与类型 |
| IDA Go 插件 / Ghidra 脚本 | ✗ | 恢复函数名 |
| **手动**：`rabin2 -zz` + `strings` | ✓ | 找 `main.` / `crypto/` / `net/http` 路径字符串，反查 xref |

**没有专用工具时的打法**（本机实况）：
1. `strings` 里搜 `main.`、`crypto/aes`、`net/http` —— Go 会把这些包路径留在二进制里。
2. 用 `axt` 从**业务字符串**反查引用点（Go 的错误信息非常啰嗦，全是线索）。
3. 注意三个结构在反编译里的形态：**interface**（itab 指针 + 数据指针）、**slice**（ptr/len/cap 三元组）、
   **string**（ptr/len）—— 伪码里看到"三个连续字段"就要想到它们是 slice/string，不是结构体。

### Rust

```bash
strings -n 8 target | grep -E "rust_begin_unwind|core::panicking|/src/|\.cargo" | head
```

| 特征 | 含义 |
|---|---|
| `rust_begin_unwind`、`core::panicking` | 确认是 Rust |
| 字符串里的 crate 路径（`/checkout/src/...`、`~/ .cargo/registry/...`） | ★ 直接暴露源码结构 |
| panic message（含文件:行号） | ★ 最强的定位线索 |
| 大量高度相似的小函数 | 泛型实例化（代码膨胀），**别逐个逆** |

**打法**：**从 panic 字符串和 xref 切入**，不要从头扫函数（泛型膨胀会让函数数量爆炸）。
tokio/async 的状态机同样要靠 xref 串起来。

---

## 5. 自定义协议 / 序列化

### 不走本节的

| 情况 | 去哪 |
|---|---|
| 只是 HTTP 参数签名 / JS 加密 | `js-reverse-webpack.md` 或 `dsl-vm-reverse.md` |
| 只是 TLS 证书/代理问题 | 走 `ctf-web` 的代理相关路线 |
| 固件里的协议栈深挖 + 仿真 | `ctf-binary` 的 `skills/ctf-binary/references/firmware-pentest.md`，再回来 |

### Phase 1 · 采集与分诊

```bash
# 本机有 pcapmap：★ 做流量题第一件事就跑它（一条命令给七块面板）
pcapmap cap.pcap
# 需要原始字段：
tshark -r cap.pcap -T fields -e frame.number -e ip.src -e tcp.payload 2>/dev/null | head -30
```

```text
□ 方向：C→S / S→C 分开看
□ 有没有握手 / 心跳 / 重连
□ 固定头？魔数？长度字段？TLV？定长？
□ 是否压缩（zlib/gzip/lz4）或帧内加密（AES/ChaCha）
```

### Phase 2 · 帧布局还原

```text
□ 对齐多条同类消息，找**不变字节**与**自增序列号**（前者=协议常量，后者=计数器/时间戳）
□ 长度字段：大端/小端 / 含头不含头（★ 最容易搞反）
□ 校验：CRC16/32、checksum、HMAC 的位置
□ 画状态机：Connect → Auth → Ready → Request/Response → Close
```

工具面：本机有 `tshark`（比 GUI Wireshark 更适合批次脚本）、`pcapmap`；
**没有** Wireshark GUI / ImHex / Kaitai Struct —— 要模板就手写 Python 解析（`py`）。

### 判据

- **协议是"两条以上同类消息对齐"才能推出来的**：只有一条消息时不要下结论。
- **长度字段搞反是最常见的错**：验证方式是把解析出来的长度**加回去**，看能不能正好切到下一条帧边界。
- 状态机要能**重放**：按你画的状态机顺序重放一遍抓到的最小会话，能对上才算还原成功。

---

## 坑（五节通用）

- **没有平台环境就硬上**：macOS 签名/`lldb`、Electron 的 `asar`、Go 的 `GoReSym` 本机都可能没有
  → 先 `command -v` 实测，缺就走不依赖它的路线（本仓纪律 §纪律 1、6）。
- **把 Swift mangled 名 / Rust 泛型膨胀 / Go interface 当成"混淆"** → 它们是编译器正常产物。
- **协议题只抓一条消息就下结论** → 至少要两条同类消息做差。
- **改编扩展/客户端的本地文件前不备份** → 先 `cp`。
