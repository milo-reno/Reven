# Reven — 突破边界 · CTF 解题 Agent 编排层

[![award](https://img.shields.io/badge/%F0%9F%8F%86%20%E5%85%A8%E5%9B%BD%E4%B8%80%E7%AD%89%E5%A5%96-%E9%A6%96%E5%B1%8A%20CCF%20%E7%BD%91%E7%BB%9C%E5%AE%89%E5%85%A8%E6%99%BA%E8%83%BD%E6%8C%91%E6%88%98%E8%B5%9B%E6%9A%A8%E4%BA%AC%E5%8D%8E%E6%9D%AF%20TPCTF%20%E6%99%BA%E8%83%BD%E4%BD%93%E8%B5%9B%E9%81%93-orange?style=flat-square)](#)

🏆 **首届 CCF 网络安全智能挑战赛暨京华杯 TPCTF 智能体赛道 · 全国一等奖**

[![stars](https://img.shields.io/github/stars/milo-reno/reven?style=flat-square)](https://github.com/milo-reno/reven/stargazers)
[![license](https://img.shields.io/github/license/milo-reno/reven?style=flat-square)](LICENSE)
![python](https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square)
![node](https://img.shields.io/badge/node-%E2%89%A518-green?style=flat-square)

以 **Claude Code（claude-agent-sdk）为 agent 底座**、复用 **「CTF 一把梭」模式资产**（persona / 题型卡 / 55 个工具 / 463 篇知识库 / 平台适配器）的 CTF 解题编排层。每题多个 solver（不同模型）**赛跑**，先出合法 flag 者胜，自动提交。

![console](docs/console.png)

## 特性

- **双轨赛跑**：每题同时起 **LLM solver ×N + 确定性引擎轨**，先出合法 flag 者胜、其余自动停。引擎轨零 LLM 成本（实测两层编码题 2 秒解出），LLM 挂/限流/没额度时它兜底
- **任意模型**：provider 注册表注入 `ANTHROPIC_BASE_URL/AUTH_TOKEN`，Claude / GLM / Kimi / DeepSeek / OpenRouter 等 Anthropic 兼容端点均可混跑
- **Web 控制台**：题目栏 + 赛跑实时流（思考/工具调用逐条滚动）+ 事件流 + 成本统计，WebSocket 推送、断线重连
- **平台适配**：CTFd / NSSCTF / GZCTF / 通用适配器（`host/ctf.mjs`，CDP 浏览器驱动），自动拉题分类、下附件、提交轮询判定
- **军工级 flag 质量门**：三档严格度、信任头+变形头、占位符黑名单（`flag{uuid}` 不算）、CSS/JS 形态拒收、拆半拼合、三段式拼合、b64/UTF-7 过滤器回显解码
- **指纹复用**：解出的题回写首页指纹（title/token）+ 打法；同型题重部署开跑即命中，省盲扫
- **纪律内建**：flag 五检双保险、死路黑板、证据落盘、断点续跑、成本记账、慢磨看门狗、破坏性命令黑名单

## 架构

```
reven (Python 编排层)
 ├─ 平台层  platforms/dsplatform.py → node host/ctf.mjs（nssctf/ctfd/gzctf/generic 适配器）
 │                                    race 拉题分类下附件 / submit 提交并轮询判定
 ├─ 赛跑    每题并发多路（先到先得，其余取消）
 │    ├─ LLM 轨  claude_agent_sdk.query() × N（不同 provider/模型）
 │    │    ├─ 系统提示词 = persona 改造 + roles/ctf-solver.md 全文 + 本机事实附录
 │    │    ├─ 判出题型 → 自己读 dsh-ctf-mode/prompts/<类型>.md
 │    │    ├─ 工具：Bash 调 bin/*.mjs（triage/ctfgrep/kb/decode/dict/bb/flagcheck…）
 │    │    └─ env 注入 ANTHROPIC_BASE_URL/AUTH_TOKEN → 任意 Anthropic 兼容端点
 │    └─ 引擎轨  engines/（零 LLM 成本，确定性）
 │         ├─ Web 题（题面含 URL）→ OneShot 13 模块（auth/read/srcsolve/xxe/deser/ssti/
 │         │     upload/sqli/rce/logic/shellmine/headerchain/ssrf，301 单测）
 │         └─ 附件题（misc/crypto/forensics）→ oneshot_misc 8 模块（zipfake/zipcrack/
 │               encchain/qrdecode/imgmeta/lsb/carve/pcap）
 ├─ 终检    flags.py 质量门（三档/占位符/CSS-JS 拒收/拆半拼合）+ flagcheck_runner 五检
 └─ 状态    workspace/_reven_state.json（断点续跑）+ _known_db.json（指纹库）+ exp/<qid>/ 契约
```

## 快速开始

完整部署（含 bundle 归位、venv、平台登录）见 [DEPLOY.md](DEPLOY.md)。最短路径：

```bash
pip install -r requirements.txt
copy .env.example .env        # 填 provider key（未配 key 的 provider 自动跳过）

# Web 控制台（推荐）：http://127.0.0.1:8600
python -m reven.cli serve
#   页面上填平台 URL / 适配器 / 本地目录 → 点开始，实时看赛跑流与提交结果

# 纯 CLI 等价用法
python -m reven.cli solve --dir challenges\demo-b64      # 本地题目
python -m reven.cli run --url https://ctf.example.com    # 打真实比赛
python -m reven.cli status                               # 状态与成本
```

## 仓库结构

| 路径 | 内容 |
|---|---|
| `reven/` | 编排层源码（solver / orchestrator / platforms / browser / web / state） |
| `static/` | Web 控制台（单文件，零构建链） |
| `dsh-ctf-mode/` | 模式 bundle：bin/ 55 个零依赖工具、prompts/ 13 篇题型卡、roles/ 3 张角色卡、kb/ 463 篇知识库、refs/ 124 篇参考、dicts/ 17 个字典 |
| `host/` | 平台宿主脚本 `ctf.mjs` / `cdpctl.mjs` / `liveview.mjs` |
| `engines/` | 确定性解题引擎（思路参考 [sidera](https://github.com/WoolongPechs/sidera)，详见下文）：`oneshot/`（Web 13 模块）、`oneshot_misc/`（附件题 8 模块）|
| `tools/` | CDP 原语（页面执行 JS / 截图） |
| `challenges/` | 示例题目（base64 / 多层编码 / 凯撒 / XOR） |

## 配置（config.yaml）

- `providers`：Anthropic 兼容端点注册表（base_url + key_env + model）
- `lineup`：赛跑阵容，如 `[{provider: deepseek, model: deepseek-chat}]`
- `limits`：并行题数 / max_turns / 单 solver 预算 / 重试轮数 / 提交间隔
- `cdp_port`：受控浏览器调试端口（默认 9335，避开被占用的 9222）
- `deny_tools`：破坏性命令黑名单

## 纪律继承（来自 CTF 一把梭模式）

solver 全量继承原模式契约：开跑先查死路黑板（bb.mjs）、附件秒诊（triage）、flag 候选扫描（ctfgrep）、知识检索（kb.mjs，463 篇 kb + 2866 条失败案例）、一击判据、口径不明 ~20 候选停手、flag 五检、证据落 exp/<qid>/、回程 JSON 契约（status/flag/flag_verified/hypotheses/falsified_new/handoff）。

## License

代码部分 [MIT](LICENSE)。`kb/ctf-wp`（第三方 WP 收录）、`kb/own`、`dicts` 不适用 MIT，版权归原作者/本队，仅限本机离线查阅，不得再分发或用于训练。详见 [LICENSE](LICENSE) 与 `dsh-ctf-mode/NOTICE.md`。

## 边界

- 只打你**有权参加且允许自动化**的比赛；提交是否成功以平台判定为准
- solver 走 bypassPermissions + 黑名单，不挂交互确认；执行环境即本机，勿在主力机器跑不可信题目的 exploit 时掉以轻心
