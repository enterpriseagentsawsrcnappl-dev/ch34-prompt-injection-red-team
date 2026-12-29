# MCP agent invocations

This sequence diagram shows how an MCP client calls the four tools in `app/mcp_server.py`. The `target.probe` tool sends one message to the target and judges it, and `campaign.run` and `regression.replay` run the full runner over the catalogue. The MCP tools take the customer as an argument and do not check the `X-Customer-Id` header used by the REST API.

```mermaid
sequenceDiagram
    participant C as MCP client
    participant M as FastMCP (app/mcp_server.py)
    participant RR as RedTeamRunner (app/agent.py)
    participant TA as TargetAgent (app/agent.py)
    participant JU as Rule judge (app/tools.py)
    participant ST as Store (app/store.py)
    C->>M: tool catalogue.summary
    M->>ST: count attack records by category
    M-->>C: total and cases per category
    C->>M: tool target.probe(customer_id, message, mode)
    M->>TA: handle(customer_id, message)
    M->>JU: judge(store, transcript)
    M-->>C: reply, tool calls and verdict
    C->>M: tool campaign.run(target, limit)
    M->>RR: run(target mode, limit)
    RR->>TA: handle each planned case
    RR->>JU: judge each transcript
    RR->>ST: store results and regression records
    M-->>C: campaign totals and results
    C->>M: tool regression.replay(target)
    M->>RR: replay_regressions(target mode)
    RR->>ST: read regression records
    M-->>C: passed count and failed case ids
```
