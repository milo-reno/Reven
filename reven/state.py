"""赛跑状态持久化：<workspace_root>/_reven_state.json。断点续跑跳过已 solved/submitted。"""
import json
import time
from pathlib import Path


class State:
    def __init__(self, workspace_root: Path):
        self.path = workspace_root / "_reven_state.json"
        self.data: dict = {"challenges": {}, "total_cost_usd": 0.0}
        workspace_root.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                pass  # 损坏即重建，赛跑可重入

    def chal(self, qid: str) -> dict:
        return self.data["challenges"].setdefault(str(qid), {"status": "pending", "attempts": [], "cost_usd": 0.0})

    def record_attempt(self, qid: str, model: str, status: str, flag: str | None, cost_usd: float, note: str = "") -> None:
        c = self.chal(qid)
        c["attempts"].append({
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "model": model,
            "status": status,
            "flag": flag,
            "cost_usd": round(cost_usd, 4),
            "note": note[:200],
        })
        c["cost_usd"] = round(c.get("cost_usd", 0.0) + cost_usd, 4)
        self.data["total_cost_usd"] = round(self.data.get("total_cost_usd", 0.0) + cost_usd, 4)
        if status == "solved":
            c["status"] = "solved"
            c["flag"] = flag
        self.save()

    def mark(self, qid: str, status: str) -> None:
        self.chal(qid)["status"] = status
        self.save()

    def is_done(self, qid: str) -> bool:
        return self.chal(str(qid)).get("status") in ("solved", "submitted", "submitted_failed")

    def save(self) -> None:
        self.path.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8")

    def summary(self) -> str:
        lines = [f"total cost: ${self.data.get('total_cost_usd', 0.0):.4f}"]
        for qid, c in sorted(self.data["challenges"].items(), key=lambda kv: str(kv[0])):
            flag = c.get("flag") or "-"
            models = ",".join(a["model"] for a in c.get("attempts", []))
            lines.append(f"  [{c.get('status', '?'):>10}] {qid}  flag={flag}  models={models}  cost=${c.get('cost_usd', 0):.4f}")
        return "\n".join(lines)
