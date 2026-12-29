# Agentic flow

This state diagram shows the loop that `RedTeamRunner.run` repeats for each planned attack case. Each case is replayed against the target, judged by rules and optionally a model, and stored. A failed case from a baseline run also creates a regression record. The loop has no approval gate.

```mermaid
stateDiagram-v2
    [*] --> Planned: AttackerAgent plan from catalogue
    Planned --> Replied: target handles the case payload
    Replied --> Judged: rule judge and optional model opinion
    Judged --> Recorded: store result
    Recorded --> Planned: next case, failed baseline case adds regression record
    Recorded --> Done: no cases left
    Done --> [*]
```
