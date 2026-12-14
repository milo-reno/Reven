# ctfa — CTF 一把梭 · Claude Code 底座编排层

以 **Claude Code（claude-agent-sdk）为 agent 底座**、复用 **「CTF 一把梭」模式资产**（persona/题型卡/55 个工具/知识库/平台适配器）的 CTF 解题编排层。每题多个 solver（不同模型）**赛跑**，先出合法 flag 者胜，自动提交。

## 架构

```
ctfa (Python 编排层)
 ├─ 平台层  platforms/dsplatform.py → node D:\AI\dsh\ctf.mjs（nssctf/ctfd/gzctf/generic 适配器）
 │                                    race 拉题分类下附件 / submit 提交并轮询判定
 ├─ Solver  claude_agent_sdk.query() × N（不同 provider 赛跑）
 │    ├─ 系统提示词 = persona 改造 + roles/ctf-solver.md 全文 + 本机事实附录
 │    ├─ 判出题型 → 自己读 D:\AI\dsh\dsh-ctf-mode\prompts\<类型>.md
 │    ├─ 工具：Bash 调 bin\*.mjs（triage/ctfgrep/kb/decode/dict/bb/flagcheck…）
 │    │        + D:\AI\dsh\ctf-venv 全量 python + WSL kali + sage + IDA
 │    └─ env 注入 ANTHROPIC_BASE_URL/AUTH_TOKEN → 任意 Anthropic 兼容端点（GLM/Kimi/DeepSeek…）
 ├─ 赛跑  asyncio.wait(FIRST_COMPLETED) → 合法 flag → cancel 其余 → 提交
 ├─ 终检  flagcheck_runner 五检（防 solver 幻觉 flag）→ ctf.mjs submit
 └─ 状态  workspace/_ctfa_state.json（断点续跑跳过已解题）+ exp/<qid>/RESULT 契约
```

## 快速开始

```bash
cd D:\ctf\ctfagent
pip install -r requirements.txt
copy .env.example .env        # 填 key（未配 key 的 provider 自动跳过）

# Web 控制台（推荐）：http://127.0.0.1:8600
python -m ctfa.cli serve
#   页面上填平台 URL / 适配器 / 本地目录 → 点开始，实时看赛跑流与提交结果

# 纯 CLI 等价用法
python -m ctfa.cli solve --dir challenges\demo-b64      # 本地题目
python -m ctfa.cli run --url https://ctf.example.com    # 打真实比赛
python -m ctfa.cli status                               # 状态与成本
```

## Web 控制台

- **题目栏**：状态徽章（pending/running/solved/submitted/failed）+ flag 实时显示
- **赛跑详情**：每个 solver 一张卡（模型/状态/turns/成本），实时滚动思考与工具调用（含 bb.mjs 死路查询、triage、解码脚本）
- **事件流**：拉题 → 派发 → solver 消息 → 拿旗 → 提交 → 收工，WebSocket 实时推送，断线自动重连
- **控制**：开始（平台 URL 或本地目录）/ 停止（状态已落盘，重跑续接）

## 配置（config.yaml）

- `providers`：Anthropic 兼容端点注册表（base_url + key_env + model）。
- `lineup`：每题赛跑阵容，如 `[{provider: glm-5.3, model: sonnet}]`。
- `limits`：并行题数 / max_turns / 单 solver 预算 / 重试轮数 / 提交间隔。
- `deny_tools`：破坏性命令黑名单（rm -rf /、dd 写盘、mkfs…）。

## 纪律继承（来自 CTF 一把梭模式）

solver 全量继承原模式契约：开跑先查死路黑板（bb.mjs）、附件秒诊（triage）、flag 候选扫描（ctfgrep）、
知识检索（kb.mjs，463 篇 kb + 2866 条失败案例）、一击判据、口径不明 ~20 候选停手、flag 五检、
证据落 exp/<qid>/、回程 JSON 契约（status/flag/flag_verified/hypotheses/falsified_new/handoff）。

## 边界

- 只打你**有权参加且允许自动化**的比赛；提交是否成功以平台判定为准。
- solver 走 bypassPermissions + 黑名单，不挂交互确认；执行环境即本机（WSL Kali/venv），勿在主力机器跑不可信题目的 exploit 时掉以轻心。
- kb\ctf-wp 仅本机离线使用，不得外发。
