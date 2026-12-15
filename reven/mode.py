"""模式资产桥：引用 dsh-ctf-mode 的 bin/roles/prompts/kb 与宿主 ctf.mjs，绝不复制。"""
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

from .config import Config

MODE_BIN = "bin"


class ModeAssets:
    """dsh-ctf-mode 资产路径 + 子进程封装。"""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.mode_root = cfg.mode_root
        self.bin = self.mode_root / MODE_BIN
        self.roles = self.mode_root / "roles"
        self.prompts = self.mode_root / "prompts"
        self.kb = self.mode_root / "kb"

    # ---------- 路径 ----------
    def prompt_for(self, category: str) -> Path | None:
        """题型卡路径（solver 判出类型后自己读）。"""
        p = self.prompts / f"{category}.md"
        return p if p.exists() else None

    def role_solver(self) -> Path:
        return self.roles / "ctf-solver.md"

    def exp_dir(self, qid: str, workspace: Path) -> Path:
        return workspace / "exp" / str(qid)

    # ---------- 子进程 ----------
    def _env(self) -> dict:
        """ctf.mjs 调用统一注入 CTF_CDP（ctf.mjs 支持 env 覆盖 CDP 端口）。"""
        env = dict(os.environ)
        env["CTF_CDP"] = f"http://127.0.0.1:{self.cfg.cdp_port}"
        return env

    def _run(self, argv: list[str], timeout: int = 600) -> tuple[int, str, str]:
        """同步子进程（CLI 侧用）。返回 (code, stdout, stderr)。"""
        p = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace", env=self._env(),
        )
        return p.returncode, p.stdout, p.stderr

    async def run_node(self, script: Path, args: list[str], timeout: int = 900) -> tuple[int, str, str]:
        """异步跑 node 脚本，返回 (code, stdout, stderr)。"""
        argv = ["node", str(script)] + args
        return await asyncio_sh(argv, timeout=timeout, env=self._env())

    def ctf_mjs_sync(self, args: list[str], timeout: int = 600) -> tuple[int, str, str]:
        """同步调宿主 ctf.mjs（CLI 侧）。"""
        return self._run(["node", str(self.cfg.ctf_mjs)] + args, timeout=timeout)

    async def ctf_mjs(self, args: list[str], timeout: int = 900) -> dict:
        """异步调宿主 ctf.mjs 并解析 JSON 输出。"""
        code, out, err = await asyncio_sh(["node", str(self.cfg.ctf_mjs)] + args, timeout=timeout, env=self._env())
        if code != 0 and not out.strip():
            raise RuntimeError(f"ctf.mjs {' '.join(args)} exit {code}: {err[-500:]}")
        # ctf.mjs 输出是 JSON（可能混多行），取最后一个完整 JSON 对象
        return extract_json(out)

    def flagcheck(self, candidate: str, evidence: str | None = None) -> tuple[bool, str]:
        """flag 五检（lib/flagcheck_runner.py，venv python 跑）。"""
        argv = [str(self.cfg.venv_python), str(self.bin / "flagcheck_runner.py"), candidate]
        if evidence:
            argv += ["--blob", evidence]
        try:
            code, out, err = self._run(argv, timeout=60)
        except subprocess.TimeoutExpired:
            return False, "flagcheck timeout"
        ok = code == 0
        detail = (out + err).strip()[-300:]
        return ok, detail

    def kb_search(self, query: str, top: int = 5) -> str:
        """知识库检索（同步，solver 通常自己调；编排层仅诊断用）。"""
        code, out, _ = self._run(["node", str(self.bin / "kb.mjs"), "search", query, "--top", str(top)], timeout=120)
        return out if code == 0 else ""


def extract_json(text: str) -> dict:
    """从混有非 JSON 行的输出里提取最后一个完整 JSON 对象。"""
    decoder = json.JSONDecoder()
    best: dict = {}
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "{":
            try:
                obj, end = decoder.raw_decode(text, i)
                if isinstance(obj, dict):
                    best = obj
                    i = end
                    continue
            except json.JSONDecodeError:
                pass
        i += 1
    if not best:
        raise ValueError(f"no JSON object found in output: {text[-400:]}")
    return best


async def asyncio_sh(argv: list[str], timeout: int = 900, env: dict | None = None) -> tuple[int, str, str]:
    """Windows 下异步跑 argv（shell=True 保证 node/python 在 PATH 可见）。"""
    import asyncio

    cmd = subprocess.list2cmdline(argv)
    proc = await asyncio.create_subprocess_shell(
        cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "", f"timeout after {timeout}s"
    decode = lambda b: b.decode("utf-8", errors="replace")  # noqa: E731
    return proc.returncode or 0, decode(out), decode(err)


def die(msg: str) -> None:
    print(f"[reven] {msg}", file=sys.stderr)
    sys.exit(1)
