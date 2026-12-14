"""SDK 冒烟测试：验证 claude-agent-sdk -> GLM 兼容端点链路可用。"""
import asyncio
import sys

from claude_agent_sdk import AssistantMessage, ClaudeAgentOptions, ResultMessage, TextBlock, query


async def main() -> int:
    options = ClaudeAgentOptions(
        system_prompt="You are a smoke test. Reply with exactly: SMOKE_OK",
        permission_mode="bypassPermissions",
        max_turns=1,
        model="sonnet",  # 走 settings.json 映射 -> glm-5.3-flash
    )
    final_text = ""
    cost = None
    async for msg in query(prompt="reply now", options=options):
        if isinstance(msg, AssistantMessage):
            for block in msg.content:
                if isinstance(block, TextBlock):
                    final_text += block.text
        elif isinstance(msg, ResultMessage):
            cost = msg.total_cost_usd
            print(f"[result] subtype={msg.subtype} is_error={msg.is_error} turns={msg.num_turns}")
    print(f"[text] {final_text.strip()[:200]}")
    print(f"[cost] {cost}")
    if "SMOKE_OK" not in final_text:
        print("SMOKE FAILED")
        return 1
    print("SMOKE PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
