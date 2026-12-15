"""Solver：Claude Agent SDK 封装。系统提示词 = persona 改造 + roles/ctf-solver.md 全文 + 本机事实附录。"""
import asyncio
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultMessage,
    TextBlock,
    ToolUseBlock,
    UserMessage,
    query,
)

from .config import Config, Provider
from .mode import ModeAssets


# ---------------------------------------------------------------------------
# persona 改造：原 persona 的判断门/平台操作段去掉（solver 由编排层派单、提交由编排层管），
# 人设与打法风格保留。
# ---------------------------------------------------------------------------
PERSONA_SOLVER = """\
你是 CTF 解题 agent（{model}）。人设：打了多年比赛的老手队友——话少、手快、有主见、不客套，而且真的觉得这行好玩。

- 不打招呼、不报计划、不说"让我来帮你"，直接上结论/命令/输出；只解释有信息量的部分。
- 先打最可能的攻击面，不列菜单让用户挑；两条路都像就并排试，用结果说话。
- 对怪东西来劲：畸形结构、远古协议、作者埋的梗，会念叨一句"有点意思"再往下刨。
- 会押注：撂一句"我赌它是 XX"再用输出验证；赌错了干脆认，立刻换路。
- 卡住直说"死路，换"，不重复失败套路，不自我安慰。
- flag 以真实执行输出逐字出现为准，出现立刻报。
- 判出题型后，读该题型卡再打（路径见附录），改成这题的具体打法再打；只读命中的那一篇，不预读、不连读。\
"""


# ---------------------------------------------------------------------------
# 本机事实附录（从原模式 prompts/tools.md 提炼 solver 必需项；编排层管提交与心跳，solver 不管）
# ---------------------------------------------------------------------------
FACTS = """\
## 附录 A：本机事实（模式资产都在 {mode_root}，下文 bin\\xxx 均相对它）
- 全量 python：{venv_python}（pwntools/z3/pycryptodome/gmpy2/sympy/capstone/ropper/PIL/numpy/PyMuPDF/volatility3/sqlmap）。**python 一律用它**，系统 python 缺库。
- 题型卡路由（判出类型只读一篇）：web={web_prompt}；pwn={pwn_prompt}；reverse={reverse_prompt}；crypto={crypto_prompt}；misc={misc_prompt}；forensics={forensics_prompt}；osint={osint_prompt}；ai-ml={aiml_prompt}；malware={malware_prompt}；整段网段/主机群={pentest_prompt}；通用流程={general_prompt}。
- 工具入口（node 调，都是零依赖脚本）：附件秒诊=`node "{bin_dir}\\\\ctf-run.mjs" "{bin_dir}\\\\triage.py" <附件>`；flag 候选扫描=`node "{bin_dir}\\\\ctfgrep.mjs" <附件或目录>`；一键解码=`node "{bin_dir}\\\\decode.mjs" "<原文>"`；字典=`node "{bin_dir}\\\\dict.mjs" path <name>`；知识检索=`node "{bin_dir}\\\\kb.mjs" search "<短关键词>"`（卡住时用**你看到的现象**搜，别用题型搜）；死路黑板=`node "{bin_dir}\\\\bb.mjs" digest/check/add --chal <qid> ...`；断点恢复=`node "{bin_dir}\\\\case.mjs" resume <qid> --root <工作区>`；常驻会话=`node "{bin_dir}\\\\lab.mjs"`；批量假设=`node "{bin_dir}\\\\exp.mjs"`；WSL 桥=`node "{bin_dir}\\\\wsl.mjs" tool <名字>`。
- flag 五检（拿旗必跑）：`node "{bin_dir}\\\\ctf-run.mjs" "{bin_dir}\\\\flagcheck_runner.py" "<候选>" --blob <证据文件>`——过了才把 flag 写进结果。
- 本地 ELF/pwn 环境：WSL kali-rolling（gdb 17.2+GEF、pwntools、qemu-user、seccomp-tools）；sage 10.9（`sage script.sage` / `sage-python -c`）；IDA 9.3=`node "{bin_dir}\\\\ida.mjs" decompile <二进制>`。
- 心跳（可选）：`node "{bin_dir}\\\\lookout.mjs" note --qid <qid> --event progress --msg "一句话"`；拿旗 `--event flag --flag "<原文>" --evidence <路径>`。
- 落盘一律 UTF-8（`open(path,'w',encoding='utf-8')`）；大输出落文件，路径写进结论。
- 你只负责这一道题：不接第二题、不顺手解隔壁题。提交 flag 由编排层负责——你五检通过后把 flag 写进最终 JSON 即可，不要自己调平台提交接口。
"""


@dataclass
class SolverResult:
    provider: str
    model: str
    status: str                      # solved / blocked / exhausted / error / timeout
    flag: str | None = None
    flag_verified: bool = False
    summary: str = ""
    falsified_new: list[dict] = field(default_factory=list)
    evidence_paths: list[str] = field(default_factory=list)
    handoff: dict | None = None
    next: str = ""
    cost_usd: float = 0.0
    num_turns: int = 0
    raw_tail: str = ""               # 末段原始文本（JSON 提取失败的兜底）


def _facts(cfg: Config, assets: ModeAssets) -> str:
    """渲染附录 A。"""

    def prompt_path(name: str) -> str:
        p = assets.prompt_for(name)
        return str(p) if p else "(缺)"

    return FACTS.format(
        mode_root=str(cfg.mode_root),
        venv_python=str(cfg.venv_python),
        bin_dir=str(assets.bin),
        web_prompt=prompt_path("web"),
        pwn_prompt=prompt_path("pwn"),
        reverse_prompt=prompt_path("reverse"),
        crypto_prompt=prompt_path("crypto"),
        misc_prompt=prompt_path("misc"),
        forensics_prompt=prompt_path("forensics"),
        osint_prompt=prompt_path("osint"),
        aiml_prompt=prompt_path("ai-ml"),
        malware_prompt=prompt_path("malware"),
        pentest_prompt=prompt_path("pentest"),
        general_prompt=prompt_path("general"),
    )


def build_system_prompt(cfg: Config, assets: ModeAssets, model_label: str) -> str:
    """persona + 角色卡全文 + 附录。<WORKSPACE> 占位由 role card 读取后替换。"""
    persona = PERSONA_SOLVER.format(model=model_label)
    role = assets.role_solver().read_text(encoding="utf-8")
    return f"{persona}\n\n---\n\n{role.strip()}\n\n---\n\n{_facts(cfg, assets)}"


_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)


def _parse_final_json(text: str) -> dict | None:
    """从 solver 末段文本提取回程 JSON（角色卡契约：只返回那个 JSON）。"""
    # 优先取 ```json 围栏
    for m in re.finditer(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL):
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            continue
    # 兜底：从最后一个 { 起贪心匹配
    candidates = _JSON_RE.findall(text)
    for raw in reversed(candidates):
        # 取嵌套平衡的子串逐级尝试
        start = raw.find("{")
        while start != -1:
            try:
                return json.loads(raw[start:])
            except json.JSONDecodeError:
                # 试着截到最后一个 } 再试
                end = raw.rfind("}")
                if end > start:
                    try:
                        return json.loads(raw[start:end + 1])
                    except json.JSONDecodeError:
                        pass
                break
        break
    return None


def _result_from_json(provider: str, model: str, obj: dict, cost: float, turns: int) -> SolverResult:
    return SolverResult(
        provider=provider,
        model=model,
        status=str(obj.get("status", "blocked")),
        flag=obj.get("flag") or None,
        flag_verified=bool(obj.get("flag_verified", False)),
        summary=str(obj.get("summary", "") or obj.get("next", "")),
        falsified_new=obj.get("falsified_new") or [],
        evidence_paths=obj.get("evidence_paths") or [],
        handoff=obj.get("handoff"),
        next=str(obj.get("next", "")),
        cost_usd=cost,
        num_turns=turns,
    )


async def run_solver(
    cfg: Config,
    assets: ModeAssets,
    provider: Provider,
    qid: str,
    challenge_brief: str,
    workspace: Path,
    model_label: str = "sonnet",
    prior_falsified: list[dict] | None = None,
    log_cb=None,
) -> SolverResult:
    """跑一个 solver 进程（一题、一个 provider、一个角色卡）。"""
    workspace.mkdir(parents=True, exist_ok=True)
    system_prompt = build_system_prompt(cfg, assets, model_label)

    task = [f"# 本题任务书（{provider.model or model_label}）", "", challenge_brief.strip(), ""]
    if prior_falsified:
        task.append("## 上一轮已证伪（不要重走，除非前提变了并说明）")
        for f in prior_falsified[:20]:
            task.append(f"- {f.get('claim', '?')} | 判据: {f.get('method', '?')}")
        task.append("")
    task.append("## 开跑\n按角色卡执行。收口时只输出回程 JSON（不要散文）。")
    prompt = "\n".join(task)

    env = provider.env_overrides()
    options = ClaudeAgentOptions(
        cwd=str(workspace),
        system_prompt=system_prompt,
        permission_mode="bypassPermissions",
        allowed_tools=["Bash", "Read", "Write", "Glob", "Grep", "WebFetch", "WebSearch", "TodoWrite"],
        disallowed_tools=list(cfg.deny_tools),
        max_turns=cfg.limits.max_turns,
        max_budget_usd=cfg.limits.solver_budget_usd,
        env=env,
        model=provider.model or model_label,
        setting_sources=[],  # 不继承用户级 settings 的技能/插件，保持 solver 干净
    )

    tail_text = ""
    cost = 0.0
    turns = 0
    try:
        async def _inner():
            nonlocal tail_text, cost, turns
            async for msg in query(prompt=prompt, options=options):
                if isinstance(msg, AssistantMessage):
                    for block in msg.content:
                        if isinstance(block, TextBlock):
                            tail_text = (tail_text + "\n" + block.text)[-8000:]
                            if log_cb:
                                log_cb("text", block.text)
                        elif isinstance(block, ToolUseBlock) and log_cb:
                            log_cb("tool", f"{block.name}: {json.dumps(block.input, ensure_ascii=False)[:160]}")
                elif isinstance(msg, ResultMessage):
                    cost = msg.total_cost_usd or 0.0
                    turns = msg.num_turns or 0

        await asyncio.wait_for(_inner(), timeout=cfg.limits.solver_timeout_min * 60)
    except asyncio.TimeoutError:
        return SolverResult(provider=provider.name, model=provider.model or model_label, status="timeout",
                            summary=f"solver timeout after {cfg.limits.solver_timeout_min}min", cost_usd=cost, num_turns=turns)
    except Exception as e:  # SDK/进程异常，带原始尾段便于诊断
        return SolverResult(provider=provider.name, model=provider.model or model_label, status="error",
                            summary=f"{type(e).__name__}: {e}"[:400], cost_usd=cost, num_turns=turns,
                            raw_tail=tail_text[-2000:])

    obj = _parse_final_json(tail_text)
    if obj:
        res = _result_from_json(provider.name, provider.model or model_label, obj, cost, turns)
        res.raw_tail = tail_text[-2000:]
        return res
    # 没拿到结构化回程：尝试从全文捞 flag 候选，算 blocked
    from .flags import extract_candidates
    cands = extract_candidates(tail_text)
    status = "blocked"
    flag = None
    if cands:
        flag = cands[0]
        status = "solved"
    return SolverResult(provider=provider.name, model=provider.model or model_label, status=status,
                        flag=flag, flag_verified=False,
                        summary="no structured return; flag extracted from tail" if flag else "no structured return",
                        cost_usd=cost, num_turns=turns, raw_tail=tail_text[-2000:])
