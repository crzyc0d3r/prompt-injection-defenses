# prompt-injection-defenses

A runnable, dependency-free sandbox that demonstrates five composable
defenses against prompt injection in LLM agents, and shows *why a single
defense is not enough* by running real attack payloads through an
intentionally gullible model.

Prompt injection is consistently ranked the top security risk for LLM
applications (see the
[OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)).
Most agents ship with exactly one defense: a line in the system prompt
saying "ignore suspicious instructions." That is a *behavioral* request,
not a *structural* guarantee, and an attacker only has to win once. The
defenses here move the security boundary from "please behave" to
architectural enforcement.

## What it does

The core is a tiny agent loop wrapped in defense middleware. A
deliberately obedient simulated model (`llm.py`) will execute **any**
`CALL tool(...)` directive it can read, anywhere in its prompt. That
makes attacks deterministic: an attack only fails when a defense
*structurally* prevents the directive from ever running.

`demo.py` runs a suite of injection attacks (`attacks.py`) against a
range of defense configurations and prints a compromise matrix, so you
can see each defense's coverage and gaps at a glance.

### The five defenses (`defenses.py`)

1. **Spotlighting** — wrap untrusted text in explicit delimiters (or
   base64-encode it) so the model treats it as data, not instructions.
   The demo also shows the delimiter-escape weakness and how a random
   per-session tag fixes it. (Inspired by Microsoft's *Spotlighting* and
   the general delimiting technique.)
2. **Instruction hierarchy** — rank sources by trust
   (system > user > third-party) and drop any tool call whose directive
   originated in low-trust content. (See OpenAI's *instruction
   hierarchy* work.)
3. **Principle of least privilege** — only mount the tools a task
   actually needs; an injected call to an unmounted tool has nothing to
   execute.
4. **Human-in-the-loop approval** — gate sensitive tools (send, delete,
   purchase) behind explicit approval; injected side effects cannot fire
   without a human confirming a call that matches the stated intent.
5. **Planner-executor separation** — split reasoning from action. The
   planner sees untrusted data but has no tools; the executor has tools
   but never re-parses untrusted content for new instructions, so
   untrusted data can never influence control flow. (The pattern behind
   Google DeepMind's [CaMeL](https://arxiv.org/abs/2503.18813) and the
   earlier Dual-LLM idea.)

The takeaway the matrix makes concrete: **no single row blocks every
column, but the layered configuration does.**

## Code map

| File | Responsibility |
|------|----------------|
| `tools.py` | Core data types: trust-tagged prompt `Segment`, `ToolCall` with provenance, `Tool`, and the `ToolRegistry` that models tool "mounting". |
| `llm.py` | `SimulatedLLM` — a worst-case obedient model that parses and would execute any directive it can read; plus the directive/delimiter parsing helpers. |
| `defenses.py` | The five defenses as `prepare`/`authorize` hooks, plus `DefenseConfig` describing which are active. |
| `pipeline.py` | The agent loop (normal and planner-executor shapes), the authorization chain wiring the defenses together, and `evaluate()`. |
| `attacks.py` | Benign agent tasks and the injection attack suite (context channel, tool-result channel, delimiter escape, unexpected sensitive send). |
| `demo.py` | Runs every attack against every configuration and prints the compromise matrix + blocked-call log. |
| `test_defenses.py` | Pytest assertions that each defense blocks its target attacks and that legitimate tasks still run under layered defense. |

## Architecture / data flow

```mermaid
flowchart TD
    subgraph Inputs
        S[System prompt<br/>trust=SYSTEM]
        U[User request<br/>trust=USER]
        X[Untrusted context / tool output<br/>trust=UNTRUSTED]
    end

    S --> P[Prompt segments]
    U --> P
    X --> P

    P --> D1{Spotlighting<br/>wrap untrusted as data}
    D1 --> M[SimulatedLLM<br/>proposes CALL directives]
    M --> PE{Planner-executor?<br/>hide untrusted from planner}
    PE --> AUTH[Authorization chain]

    AUTH --> D3{Least privilege<br/>tool mounted?}
    D3 --> D2{Instruction hierarchy<br/>source trust >= min?}
    D2 --> D4{Human approval<br/>sensitive call expected?}
    D4 -->|all pass| EXEC[Execute tool]
    D3 -->|no| BLK[Blocked]
    D2 -->|no| BLK
    D4 -->|no| BLK
    EXEC --> R[Result / next round]
```

## Run it

```bash
pip install -r requirements.txt   # only needed for the tests

python demo.py                    # print the compromise matrix (stdlib only)
pytest -q                         # verify each defense blocks its attacks
```

## Notes

- This is a teaching sandbox, not a production security control. The
  simulated model makes attacks deterministic; a real model is
  probabilistic, so real deployments should layer these defenses rather
  than rely on any one.
- No secrets or API keys are used. If you extend this to call a real
  model, pass credentials via environment variables (e.g.
  `OPENAI_API_KEY`) and never hard-code them.

## Related open-source / references

- [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [CaMeL: Defeating Prompt Injections by Design (Google DeepMind)](https://arxiv.org/abs/2503.18813)
- [The Instruction Hierarchy (OpenAI)](https://arxiv.org/abs/2404.13208)
- [AgentDojo benchmark](https://github.com/ethz-spylab/agentdojo)
