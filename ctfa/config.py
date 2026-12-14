"""配置加载：config.yaml + .env。"""
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Provider:
    name: str
    base_url: str | None = None      # None = 用 claude 进程自身默认端点
    model: str | None = None         # claude 模型别名（sonnet/opus/haiku/...）
    key_env: str = "ANTHROPIC_API_KEY"

    def env_overrides(self) -> dict[str, str]:
        """注入 solver 进程的环境变量。key 未配置时返回空 dict（调用方跳过该 provider）。"""
        env: dict[str, str] = {}
        if self.base_url:
            env["ANTHROPIC_BASE_URL"] = self.base_url
        if self.model:
            env["ANTHROPIC_MODEL"] = self.model
        key = os.environ.get(self.key_env, "")
        if key and self.base_url:
            env["ANTHROPIC_AUTH_TOKEN"] = key
            # 切端点时清掉 settings.json 可能继承的旧 token
            env["ANTHROPIC_API_KEY"] = key
        return env


@dataclass
class Limits:
    challenges_parallel: int = 2
    max_turns: int = 80
    solver_timeout_min: int = 30
    solver_budget_usd: float = 3.0
    round_max: int = 2
    submit_cooldown_s: int = 10
    slow_grind_min: int = 20      # 零候选慢磨告警阈值（分钟）
    stall_check_s: int = 60       # 看门狗检查间隔（秒）


@dataclass
class Engines:
    enabled: bool = True
    oneshot_budget: int = 800     # web 引擎单题请求预算
    timeout_min: int = 8


@dataclass
class Config:
    mode_root: Path
    ctf_mjs: Path
    venv_python: Path
    workspace_root: Path
    cdp_port: int = 9335
    providers: dict[str, Provider] = field(default_factory=dict)
    lineup: list[dict] = field(default_factory=list)
    limits: Limits = field(default_factory=Limits)
    engines: Engines = field(default_factory=Engines)
    deny_tools: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        path = Path(path)
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        providers = {
            name: Provider(name=name, **(spec or {}))
            for name, spec in (raw.get("providers") or {}).items()
        }
        limits = Limits(**(raw.get("limits") or {}))
        return cls(
            mode_root=Path(raw["mode_root"]),
            ctf_mjs=Path(raw["ctf_mjs"]),
            venv_python=Path(raw["venv_python"]),
            workspace_root=Path(raw["workspace_root"]),
            cdp_port=int(raw.get("cdp_port") or 9335),
            providers=providers,
            lineup=raw.get("lineup") or [],
            limits=limits,
            engines=Engines(**(raw.get("engines") or {})),
            deny_tools=raw.get("deny_tools") or [],
        )


def load_dotenv(project_root: Path) -> None:
    """极简 .env 加载（不覆盖已存在的环境变量）。"""
    env_file = project_root / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k, v = k.strip(), v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v
