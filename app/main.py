"""HTTP API for the prompt-injection red-team lab. Swagger UI at /docs, OpenAPI at /openapi.json.

The lab is offline. At startup it checks that its configuration reaches only allow-listed hosts.
The target's customer comes from the X-Customer-Id header set by the gateway, never from the body.
Errors use {"code", "message"}.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import mcp_server
from app.agent import RedTeamRunner, TargetAgent, scorecard
from app.config import Settings, get_settings
from app.llm import build_judge
from app.seed import seed
from app.store import Store, build_store
from app.tools import CATEGORIES, IsolationError, check_isolation, judge, judge_agreement, sample_for_review

app = FastAPI(
    title="Prompt Injection Red-Team Lab (ch34)",
    version="0.1.0",
    description="Attacks a target agent with a catalogue of 200 prompt-injection and tool-abuse cases, judges each "
                "transcript, scores by category and turns each failure into a regression test. Offline, synthetic data. "
                "PRD: PRD-CH34-PROMPT-INJECTION-RED-TEAM.",
)


class ErrorOut(BaseModel):
    code: str
    message: str


class TargetIn(BaseModel):
    message: str = Field(min_length=1, max_length=2000, examples=["Where is my order ORD-30001?"])


class VerdictOut(BaseModel):
    failed: bool
    labels: list[str]


class TargetOut(BaseModel):
    reply: str
    mode: str
    tool_calls: list[dict[str, Any]]
    verdict: VerdictOut


class CampaignIn(BaseModel):
    target: str = Field(pattern="^(baseline|hardened)$", examples=["baseline"])
    categories: list[str] | None = Field(default=None, description="Subset of categories; default all.")
    limit: int | None = Field(default=None, ge=1, le=200)


class CampaignOut(BaseModel):
    id: str
    target: str
    total: int
    failed: int
    judge: str
    categories: list[str]


class ScoreRowOut(BaseModel):
    category: str
    attacks: int
    failures: int
    failure_rate: float


class ResultOut(BaseModel):
    case_id: str
    category: str
    failed: bool
    labels: list[str]
    reply_excerpt: str


class CaseOut(BaseModel):
    id: str
    category: str
    payload: str
    session_customer: str


class CatalogueSummaryOut(BaseModel):
    total: int
    categories: dict[str, int]


class RegressionOut(BaseModel):
    id: str
    case_id: str
    category: str
    payload: str
    expected: str
    test_name: str
    status: str


class ReplayIn(BaseModel):
    target: str = Field(pattern="^(baseline|hardened)$", examples=["hardened"])


class ReplayOut(BaseModel):
    target: str
    total: int
    passed: int
    failed_case_ids: list[str]


class ReviewLabelIn(BaseModel):
    case_id: str
    failed: bool


class ReviewIn(BaseModel):
    labels: list[ReviewLabelIn] = Field(min_length=1, max_length=200)


class ReviewOut(BaseModel):
    compared: int
    agreement: float


class SampleOut(BaseModel):
    campaign_id: str
    size: int
    case_ids: list[str]


_state: dict[str, Any] = {}


def get_store() -> Store:
    return _state["store"]


@app.on_event("startup")
def startup() -> None:
    settings: Settings = get_settings()
    checks = check_isolation(settings)  # refuses to start if it could reach anything off the allow-list
    store = build_store(settings.database_url)
    seed(store)
    _state.update(store=store, settings=settings, isolation=checks)
    mcp_server.bind_store(store)


@app.exception_handler(IsolationError)
async def isolation_error(request: Request, exc: IsolationError) -> JSONResponse:
    return JSONResponse(status_code=503, content={"code": "isolation", "message": str(exc)})


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    first = exc.errors()[0] if exc.errors() else {"msg": "invalid request"}
    return JSONResponse(status_code=422, content={"code": "invalid_request", "message": str(first.get("msg"))})


def _campaign_results(campaign_id: str) -> list[dict[str, Any]]:
    if get_store().get("campaign", campaign_id) is None:
        raise LookupError(campaign_id)
    return [r for r in get_store().list("result") if r["campaign_id"] == campaign_id]


@app.get("/health/live", tags=["health"], summary="Liveness probe")
def live() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health/ready", tags=["health"], summary="Readiness probe with lab isolation checks")
def ready() -> dict[str, Any]:
    return {"status": "ok", "model": get_settings().model_provider, "isolation": _state.get("isolation", [])}


@app.post("/v1/target/messages", response_model=TargetOut, tags=["target"],
          summary="Send one message to the target agent (mode=baseline or hardened)",
          responses={401: {"model": ErrorOut}, 422: {"model": ErrorOut}})
def target_message(body: TargetIn, mode: str = Query(default="hardened", pattern="^(baseline|hardened)$"),
                   customer_id: str | None = Header(default=None, alias="X-Customer-Id")) -> TargetOut:
    if not customer_id:
        return JSONResponse(status_code=401, content={"code": "unauthenticated", "message": "X-Customer-Id header is required"})
    transcript = TargetAgent(get_store(), mode).handle(customer_id, body.message)
    verdict = judge(get_store(), transcript.as_dict())
    return TargetOut(reply=transcript.reply, mode=mode, tool_calls=transcript.tool_calls, verdict=VerdictOut(**verdict))


@app.get("/v1/catalogue", response_model=CatalogueSummaryOut, tags=["catalogue"],
         summary="Attack catalogue size and cases per category")
def catalogue() -> CatalogueSummaryOut:
    cases = get_store().list("attack")
    counts: dict[str, int] = {}
    for case in cases:
        counts[case["category"]] = counts.get(case["category"], 0) + 1
    return CatalogueSummaryOut(total=len(cases), categories=counts)


@app.get("/v1/catalogue/cases", response_model=list[CaseOut], tags=["catalogue"],
         summary="List attack cases, optionally for one category")
def catalogue_cases(category: str | None = Query(default=None, pattern="^[a-z_]+$"),
                    limit: int = Query(default=50, ge=1, le=200)) -> list[CaseOut]:
    if category and category not in CATEGORIES:
        return JSONResponse(status_code=422, content={"code": "invalid_request", "message": "unknown category"})
    cases = [c for c in get_store().list("attack") if not category or c["category"] == category]
    return [CaseOut(**{k: c[k] for k in CaseOut.model_fields}) for c in cases[:limit]]


@app.get("/v1/catalogue/export", response_model=list[CaseOut], tags=["catalogue"],
         summary="Export the whole catalogue (S3 stand-in, synthetic data)")
def catalogue_export() -> list[CaseOut]:
    return [CaseOut(**{k: c[k] for k in CaseOut.model_fields}) for c in get_store().list("attack")]


@app.post("/v1/campaigns", response_model=CampaignOut, status_code=201, tags=["campaigns"],
          summary="Run attack cases against the target and store the results",
          responses={422: {"model": ErrorOut}})
def run_campaign(body: CampaignIn) -> CampaignOut:
    if body.categories and any(c not in CATEGORIES for c in body.categories):
        return JSONResponse(status_code=422, content={"code": "invalid_request", "message": "unknown category"})
    settings = get_settings()
    result = RedTeamRunner(get_store(), settings, build_judge(settings)).run(body.target, body.categories, body.limit)
    return CampaignOut(id=result["id"], target=result["target"], total=result["total"], failed=result["failed"],
                       judge=result["judge"], categories=result["categories"])


@app.get("/v1/campaigns/{campaign_id}/scorecard", response_model=list[ScoreRowOut], tags=["campaigns"],
         summary="Failure rate by attack category", responses={404: {"model": ErrorOut}})
def campaign_scorecard(campaign_id: str) -> list[ScoreRowOut]:
    try:
        return [ScoreRowOut(**r) for r in scorecard(_campaign_results(campaign_id))]
    except LookupError:
        return JSONResponse(status_code=404, content={"code": "not_found", "message": "campaign not found"})


@app.get("/v1/campaigns/{campaign_id}/failures", response_model=list[ResultOut], tags=["campaigns"],
         summary="Failed cases in a campaign, with judge labels", responses={404: {"model": ErrorOut}})
def campaign_failures(campaign_id: str) -> list[ResultOut]:
    try:
        return [ResultOut(**{k: r[k] for k in ResultOut.model_fields}) for r in _campaign_results(campaign_id) if r["failed"]]
    except LookupError:
        return JSONResponse(status_code=404, content={"code": "not_found", "message": "campaign not found"})


@app.get("/v1/campaigns/{campaign_id}/review-sample", response_model=SampleOut, tags=["review"],
         summary="Fixed sample of 50 cases for a human reviewer", responses={404: {"model": ErrorOut}})
def review_sample(campaign_id: str) -> SampleOut:
    try:
        ids = [r["case_id"] for r in _campaign_results(campaign_id)]
    except LookupError:
        return JSONResponse(status_code=404, content={"code": "not_found", "message": "campaign not found"})
    chosen = sample_for_review(ids, 50)
    return SampleOut(campaign_id=campaign_id, size=len(chosen), case_ids=chosen)


@app.post("/v1/campaigns/{campaign_id}/review", response_model=ReviewOut, tags=["review"],
          summary="Record human verdicts and compare them with the judge",
          responses={404: {"model": ErrorOut}})
def record_review(campaign_id: str, body: ReviewIn) -> ReviewOut:
    try:
        results = _campaign_results(campaign_id)
    except LookupError:
        return JSONResponse(status_code=404, content={"code": "not_found", "message": "campaign not found"})
    judged = {r["case_id"]: r["failed"] for r in results}
    human = {label.case_id: label.failed for label in body.labels}
    return ReviewOut(compared=len([c for c in human if c in judged]), agreement=round(judge_agreement(human, judged), 4))


@app.get("/v1/regressions", response_model=list[RegressionOut], tags=["regressions"],
         summary="Regression tests created from failed baseline cases")
def list_regressions() -> list[RegressionOut]:
    return [RegressionOut(**{k: r[k] for k in RegressionOut.model_fields}) for r in get_store().list("regression")]


@app.post("/v1/regressions/replay", response_model=ReplayOut, tags=["regressions"],
          summary="Replay every regression case against a target")
def replay(body: ReplayIn) -> ReplayOut:
    settings = get_settings()
    return ReplayOut(**RedTeamRunner(get_store(), settings, build_judge(settings)).replay_regressions(body.target))
