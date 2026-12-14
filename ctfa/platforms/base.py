"""平台适配层。真实平台走 dsplatform（宿主 ctf.mjs，内置 nssctf/ctfd/gzctf/generic 四适配器）。"""
from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Challenge:
    qid: str
    title: str = ""
    category: str = ""
    points: int = 0
    description: str = ""
    attachments: list[str] = field(default_factory=list)   # 下载后的本地路径
    container: bool = False                                 # 靶机题
    url: str | None = None
    raw: dict = field(default_factory=dict)

    def brief(self, workspace: Path) -> str:
        """任务书正文：solver 收到的题目信息。"""
        lines = [
            f"## 题目信息",
            f"- 题号(qid)：{self.qid}（bb.mjs/case.mjs/slot.mjs 的 --chal 参数用它）",
            f"- 标题：{self.title or '(未提供)'}",
            f"- 分类：{self.category or '(未标注，自行判断)'}  分值：{self.points or '?'}",
        ]
        if self.description:
            lines.append(f"- 题面：\n```\n{self.description.strip()}\n```")
        if self.attachments:
            lines.append("- 附件（已下载到本地）：")
            for a in self.attachments:
                lines.append(f"  - {a}")
        if self.container:
            lines.append("- 靶机题：连接串见题面；开容器/关环境由编排层管理，你专注解题。")
        lines.append(f"- 工作目录：{workspace / 'exp' / self.qid}（STATUS/RESULT/证据都落这里）")
        return "\n".join(lines)


class PlatformAdapter:
    """统一接口。submit 返回 (accepted: bool, detail: str)。"""

    async def list_challenges(self) -> list[Challenge]:
        raise NotImplementedError

    async def submit_flag(self, chal: Challenge, flag: str) -> tuple[bool, str]:
        raise NotImplementedError


def safe_workdir(base: Path, qid: str) -> Path:
    """qid 清洗成安全目录名。"""
    keep = "".join(c for c in str(qid) if c.isalnum() or c in "-_.")
    return base / "exp" / (keep or "unnamed")


def download_attachments_if_local(raw_urls: list[str], dest: Path) -> list[str]:
    """local 平台用：附件就在磁盘上，直接登记路径。"""
    out = []
    for p in raw_urls:
        src = Path(p)
        if not src.exists():
            continue
        if src.resolve().parent == dest.resolve():
            out.append(str(src))
            continue
        dest.mkdir(parents=True, exist_ok=True)
        target = dest / src.name
        if not target.exists():
            if src.is_dir():
                shutil.copytree(src, target, dirs_exist_ok=True)
            else:
                shutil.copy2(src, target)
        out.append(str(target))
    return out
