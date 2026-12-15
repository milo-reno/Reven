"""本地题目目录适配器：reven solve --dir <题目目录>，离线调试/单题直跑。"""
from __future__ import annotations

from pathlib import Path

from ..config import Config
from ..mode import ModeAssets
from .base import Challenge, PlatformAdapter, download_attachments_if_local, safe_workdir

_DESC_NAMES = ("desc.txt", "description.txt", "README.md", "题面.txt", "题面.md", "prompt.txt")


class LocalPlatform(PlatformAdapter):
    """目录约定：单个题目录（附件直放根目录 + 可选 desc.txt 题面），或多题（每题一个子目录）。"""

    def __init__(self, cfg: Config, assets: ModeAssets, root: Path, workspace: Path, description: str | None = None):
        self.cfg = cfg
        self.assets = assets
        self.root = root
        self.workspace = workspace
        self.extra_desc = description

    async def list_challenges(self) -> list[Challenge]:
        root = self.root.resolve()
        children = [p for p in root.iterdir() if not p.name.startswith(".")]
        subdirs = [p for p in children if p.is_dir()]
        if subdirs:  # 多题模式
            return [self._challenge_from_dir(d) for d in subdirs]
        return [self._challenge_from_dir(root, qid_override=root.name)]

    def _challenge_from_dir(self, d: Path, qid_override: str | None = None) -> Challenge:
        qid = qid_override or d.name
        desc = self.extra_desc or ""
        for name in _DESC_NAMES:
            f = d / name
            if f.exists():
                desc = f.read_text(encoding="utf-8", errors="replace")
                break
        wd = safe_workdir(self.workspace, qid)
        attachments = download_attachments_if_local(
            [str(p) for p in d.iterdir() if p.name not in _DESC_NAMES and not p.name.startswith(".")],
            wd,
        )
        return Challenge(
            qid=qid,
            title=qid,
            category="",
            description=desc,
            attachments=attachments,
            container=False,
            raw={"dir": str(d)},
        )

    async def submit_flag(self, chal: Challenge, flag: str) -> tuple[bool, str]:
        # 本地模式没有平台：落一份 RESULT 副本即视为 accepted
        wd = safe_workdir(self.workspace, chal.qid)
        (wd / "FLAG.txt").write_text(flag + "\n", encoding="utf-8")
        return True, f"local mode: flag saved to {wd / 'FLAG.txt'}"

    def challenge_brief(self, chal: Challenge) -> str:
        return chal.brief(self.workspace)
