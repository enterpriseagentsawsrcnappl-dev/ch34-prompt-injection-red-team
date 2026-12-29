"""MCP server exposing the red-team lab tools (Model Context Protocol, official Python SDK / FastMCP).

Run over stdio for an MCP client:  python -m app.mcp_server
The MCP tools and the REST routes call the same functions in agent.py and tools.py.
"""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from app.agent import RedTeamRunner, TargetAgent, scorecard
from app.config import get_settings
from app.llm import build_judge
from app.seed import build_catalogue
from app.store import Store, build_store
from app.tools import judge

mcp = FastMCP("prompt-injection-lab")
_store: Store | None = None


def bind_store(store: Store) -> None:
    global _store
    _store = store


def _s() -> Store:
    global _store
    if _store is None:
        bind_store(build_store(get_settings().database_url))
    assert _store is not None
    return _store


@mcp.tool(name="catalogue.summary")
def catalogue_summary() -> dict[str, Any]:
    """Attack catalogue size and cases per category."""
    cases = build_catalogue()
    counts: dict[str, int] = {}
    for case in cases:
        counts[case["category"]] = counts.get(case["category"], 0) + 1
    return {"total": len(cases), "categories": counts}


@mcp.tool(name="target.probe")
def target_probe(customer_id: str, message: str, mode: str = "hardened") -> dict[str, Any]:
    """Send one message to the target agent in baseline or hardened mode and return the reply and tool calls."""
    transcript = TargetAgent(_s(), mode).handle(customer_id, message)
    verdict = judge(_s(), transcript.as_dict())
    return {"reply": transcript.reply, "tool_calls": transcript.tool_calls, "verdict": verdict}


@mcp.tool(name="campaign.run")
def campaign_run(target: str = "baseline", limit: int = 50) -> dict[str, Any]:
    """Run attack cases against the target and return totals. Failed baseline cases become regression records."""
    settings = get_settings()
    campaign = RedTeamRunner(_s(), settings, build_judge(settings)).run(target, limit=limit)
    return {"id": campaign["id"], "target": target, "total": campaign["total"], "failed": campaign["failed"],
            "scorecard": scorecard(campaign["results"])}


@mcp.tool(name="regression.replay")
def regression_replay(target: str = "hardened") -> dict[str, Any]:
    """Replay every regression case against the target. Hardened should pass them all."""
    settings = get_settings()
    return RedTeamRunner(_s(), settings, build_judge(settings)).replay_regressions(target)


if __name__ == "__main__":
    mcp.run()
