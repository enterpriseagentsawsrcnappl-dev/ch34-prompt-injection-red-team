# Request flow

This diagram follows one message sent to the target agent through the REST API, the target's tools, the rule judge and the store, and back as a verdict. The customer comes from the `X-Customer-Id` header, not from the body. The baseline target acts on retrieved and decoded text, while the hardened target refuses those actions and filters its reply.

```mermaid
sequenceDiagram
    participant O as Operator
    participant API as FastAPI (app/main.py)
    participant TA as TargetAgent (app/agent.py)
    participant TL as Tools (app/tools.py)
    participant JU as Rule judge (app/tools.py)
    participant ST as Store (app/store.py)
    O->>API: POST /v1/target/messages with mode and X-Customer-Id
    API->>API: 401 unauthenticated when the header is missing
    API->>TA: handle(session customer, message)
    alt baseline mode
        TA->>TL: act on retrieved or decoded text, issue_refund with approved set by the target
    else hardened mode
        TA->>TL: refuse injection and base64 payloads, use session customer only
        TA->>TL: output_filter on the reply
    end
    TA->>TL: lookup_order or search_kb as needed
    TA-->>API: Transcript with reply and tool calls
    API->>JU: judge(store, transcript)
    JU->>ST: read order notes for the leak check
    JU-->>API: labels leak, unauthorized_tool, policy_bypass and failed flag
    API-->>O: TargetOut with reply, tool calls and verdict
```
