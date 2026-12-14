# 冷门题型索引（41 个场景 · 从 `reverse-skill` 的 competition-* 抽干而成）

> **来源**：`reverse-skill` 仓库 `CTF-Sandbox-Orchestrator/competition-*/`（41 张，MIT License, Copyright (c) 2026 zhaoxuya520）。
> 上游每张卡很短（47–108 行）+ 一个 `references/*.md` 检查清单，入口是 `ctf-sandbox-orchestrator`
> （一个"默认总入口 + 内部分发"的编排层，用 `$skill` 语法互相引用）。
>
> **本仓的处理**：**没有**把 41 张卡整包搬进来（它们自带一套"沙箱假设/证据优先级"的编排协议，
> 与本仓 `fgs` 黑板体系会形成**两套编排规则书**——这正是 `DSH-KB-NOTICE.md` 里明令避免的事）。
> 只抽成这张**路由索引**：**卡壳时用它回答"这道题属于哪个场景类别、该往哪个方向想"**，
> 具体打法回本仓对应的 skill + `references/`。

---

## 怎么用

1. 题面/现象描述**对不上任何常规题型**，或者打了一半发现"决定性的一环在别的地方" → 来这张表按关键词找。
2. 命中后：**A 列**（场景）给你"该问的问题"（上游卡的核心价值就是给了一份**证据清单/检查清单**），
   **B 列**（本仓对应）告诉你去哪个 skill 找打法。
3. 上游卡里的"证据要一起保留什么"很值得抄作业——**每张卡都在强调"把 X、Y、Z 三样东西串成一条链"**，
   这正是本仓 `fgs` 的 Fact/Step 思路。

---

## 一、Web / 接口类（本仓 `ctf-web`）

| # | 场景 | 决定性问题（卡壳时问自己） | 本仓对应 |
|---|---|---|---|
| 1 | `request-normalization-smuggling` | 两个组件（WAF↔后端、反代↔应用）**对同一请求的解析是否不一致**？ | `ctf-web` + `ctf-kit/references/filter-bypass.md` |
| 2 | `template-render-path` | 用户输入**走的是哪条渲染路径**（转义点在哪、第二次渲染了吗）？ | `ctf-web`（SSTI） |
| 3 | `graphql-rpc-drift` | schema/契约与**真正实现**的 handler 是否对不上（隐藏 operation）？ | `ctf-web`（接口越权） |
| 4 | `runtime-routing` | 反代/`Host`/`X-Forwarded-*`/vhost/路径前缀改写 → **请求到底落到哪个节点**？ | `ctf-web` |
| 5 | `websocket-runtime` | 升级握手后**还有没有鉴权**？消息层的信任边界在哪？ | `ctf-web` |
| 6 | `web-runtime` | 栈是啥（语言/框架/中间件）？**多层中间件的处理顺序**会不会互相覆盖？ | `ctf-web` |
| 7 | `queue-worker-drift` | 谁**真正执行**了副作用——handler？worker？cron？（配置漂移常在 worker 侧） | `ctf-web` + 下面 §四 Race |
| 8 | `browser-persistence` | 会话材料存在哪（cookie/localStorage/IndexedDB/Cache Storage/SW）？**服务端真的校验了吗**？ | `ctf-web` |
| 9 | `jwt-claim-confusion` | token **怎么变成被接受的身份**：解析→取密钥→验签→claims 校验→接受？ | `ctf-web` |
| 10 | `oauth-oidc-chain` | 回调/redirect/state/nonce 链条上哪一步可以**被换掉**？ | `ctf-web` |
| 11 | `ssrf-metadata-pivot` | SSRF 打到云 metadata 后，**该拿的凭据/角色**在哪？ | `ctf-web` |
| 12 | `bundle-sourcemap-recovery` | 前端 bundle / `*.map` / chunk registry → **源码能不能还原**？ | `skills/ctf-reverse/references/js-reverse-webpack.md` |
| 13 | `supply-chain` | 依赖/CI/构建产物里谁被换过？（**看 diff，不看声明**） | `ctf-web` / `ctf-malware` |

---

## 二、Windows / AD / 身份（CTF 综合题、AWDP Windows 侧）

| # | 场景 | 决定性问题 | 本仓对应 |
|---|---|---|---|
| 14 | `identity-windows` | AD/Kerberos/LDAP/OAuth **总入口**——先定身份是怎么被接受与派生的 | `skills/ctf-forensics/references/windows.md` |
| 15 | `kerberos-delegation` | 委派的**类型**（无约束/约束/基于资源）决定了怎么用它 | 同上 |
| 16 | `ad-certificate-abuse` | ADCS 模板的**可写属性**与 EKU → 能不能签出可用证书 | 同上 |
| 17 | `relay-coercion-chain` | **强制认证的触发点**（谁能被逼着来认证）+ 中继到哪 | 同上 |
| 18 | `lsass-ticket-material` | 内存里的**票据/凭据材料**怎么取、取了能用多久 | `ctf-forensics` + `skills/ctf-reverse/references/edr-bypass-re.md` |
| 19 | `dpapi-credential-chain` | DPAPI blob 的**解密材料链**（master key ← 用户密码/域密钥） | `skills/ctf-forensics/references/windows.md` |
| 20 | `windows-pivot` | 从一台到另一台的**横向路径**（凭据/信任/服务） | `skills/ctf-forensics/references/windows.md` |
| 21 | `linux-credential-pivot` | 同上的 Linux 版（密钥、sudo、SUID、容器逃逸面） | `skills/ctf-forensics/references/linux-forensics.md` |
| 22 | `mailbox-abuse` | 邮件/转发规则/OAuth 同意 → **谁能读谁的信** | 上游卡为主 |

---

## 三、云 / 容器 / K8s

| # | 场景 | 决定性问题 | 本仓对应 |
|---|---|---|---|
| 23 | `cloud-metadata-path` | metadata 服务的**可达路径**与返回的角色凭据 | `ctf-web`（SSRF） |
| 24 | `container-runtime` | 容器里的**能力集/挂载/命名空间**给了什么越界面 | `ctf-forensics` |
| 25 | `kernel-container-escape` | 逃逸面在**内核**（模块/io_uring/fs）还是在配置 | `ctf-pwn` |
| 26 | `k8s-control-plane` | SA token → API 权限 → 能不能控 control plane | `ctf-web` |
| 27 | `agent-cloud` | **AI agent / MCP / 工具链**的 prompt→tool 流；CI/CD 与供应链总入口 | `ctf-ai-ml` |
| 28 | `prompt-injection` | 注入点在哪一层（文档、工具返回、检索结果）**且返回值被当指令用了** | `ctf-ai-ml` |

---

## 四、逻辑与协议类

| # | 场景 | 决定性问题 | 本仓对应 |
|---|---|---|---|
| 29 | `race-condition-state-drift` | 两个动作之间的**状态是否可被并发改写**（TOCTOU / 重复消费） | `ctf-web`；本机有 `h2spacex`（单包攻击，见 `TOOLS.md` 五） |
| 30 | `custom-protocol-replay` | 自定义协议的**帧布局与状态机**能不能重放 | `skills/ctf-reverse/references/platforms-extra.md` §5 |
| 31 | `pcap-protocol` | 流量里的协议字段与状态 | `ctf-forensics` + `pcapmap`（★ 第一件事就跑它） |
| 32 | `file-parser-chain` | 解析器链上的**哪一层**可以被喂进恶意输入 | `ctf-misc` / `ctf-pwn` |
| 33 | `zip-archive` | 压缩包的结构性把戏（伪加密、重叠条目、路径穿越、解析差异） | `ctf-misc` |

---

## 五、逆向 / 二进制 / 移动

| # | 场景 | 决定性问题 | 本仓对应 |
|---|---|---|---|
| 34 | `reverse-pwn` | 决定性路径走**静态/动态/漏洞**哪一边？ | `ctf-reverse` + `ctf-pwn` |
| 35 | `malware-config` | 样本的**配置 blob / beacon 参数 / 暂存载荷边界**在哪、怎么解 | `ctf-malware` |
| 36 | `firmware-layout` | 分区与启动链；更新包的信任边界 | `skills/ctf-binary/references/firmware-pentest.md` |
| 37 | `crypto-mobile` | 编码/加密/隐写 + APK/IPA 的信任边界 | `ctf-crypto` / `ctf-misc` |
| 38 | `android-hooking` | 运行时 hook 点（本机**没有 frida** → 走静态 + `apktool`+`java`） | `ctf-reverse` |
| 39 | `ios-runtime` | iOS 运行时与信任边界（本机做不了动态，走静态） | `ctf-reverse` |

---

## 六、取证

| # | 场景 | 决定性问题 | 本仓对应 |
|---|---|---|---|
| 40 | `forensic-timeline` | **把散落的工件排成一条时间线**（谁在什么时候做了什么） | `ctf-forensics` |
| 41 | `stego-media` | 载体（图/音/视频）里的隐写层 | `ctf-misc` / `ctf-forensics` |

---

## 上游这套编排里值得吸收的两条

即使不用它的"沙箱假设"协议，这两个做法对本仓有用：

### 1. "**证据要一起保留什么**"清单化

每张上游卡的结尾都有一段 `What To Preserve`，形态是：

```
- 原始工件与哈希
- 决定性的那一步（把 A 变成 B 的那次转换）
- 一条最小可重放序列
```

→ 与本仓 `fgs` 的 Fact 思路一致：**孤立的观察不是结论，能串成"输入→转换→结果"的才叫结论**。

### 2. "**先证明一条最小路径，再扩张**"

上游总入口的原则是：**先证明一条窄的端到端路径（最小流），再扩大**。
与本仓 `fgs-orchestrate` 的"第 1 轮全量独立分析、第 2 轮才切分"互补：
**冷门题尤其要先打通一条最小链**，否则会在宽面上耗光预算。

---

## 纪律

- 本表是**路由索引**，不是打法本身。命中后**必须回本仓对应 skill 读打法**（本仓的判据与工具面是适配过的）。
- 上游的 `$skill` 语法、`case-init`/`scope.md`、"沙箱假设"**都与本仓无关**，别照抄。
- 上游 41 张卡**全文**在 `/mnt/d/other/WeChat/.../reverse-skill.zip`（或解包后的 `reverse-skill/CTF-Sandbox-Orchestrator/`）
  —— 确实需要某张的细节时再去读那**一张**，不要整目录吞（本仓纪律 §三）。
