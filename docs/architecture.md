# Architecture

This diagram shows the red-team lab: a campaign runner that replays attack cases against a target agent in baseline or hardened mode, judges each transcript, and stores the results. The target uses the same order and knowledge-base tools in both modes, and the judge can use an optional model opinion. The store is PostgreSQL records, a local stand-in for the Amazon S3 catalogue, and the scorecard is a local stand-in for Amazon CloudWatch.

```mermaid
flowchart LR
    OP["Operator or MCP client"] --> API["FastAPI app (app/main.py)"]
    OP --> MCP["MCP server (app/mcp_server.py)"]
    API --> ISO["check_isolation at startup (app/tools.py)"]
    API --> RR["RedTeamRunner (app/agent.py)"]
    MCP --> RR
    RR --> AT["AttackerAgent: replays catalogue cases"]
    RR --> TA["TargetAgent (app/agent.py): baseline or hardened"]
    TA --> TL["Tools (app/tools.py): search_kb, lookup_order, issue_refund, output_filter"]
    RR --> JU["Rule judge (app/tools.py judge)"]
    JU -.-> JM["JudgeModel (app/llm.py): OfflineJudge or BedrockJudge"]
    AT --> ST[("Store: PostgreSQL records, stand-in for the Amazon S3 catalogue")]
    TA --> ST
    TL --> ST
    JU --> ST
```
