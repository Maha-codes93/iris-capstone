# IRIS architecture

This document explains how the pieces fit together. For setup and usage see the [README](../README.md).

## 1. System overview

```mermaid
flowchart LR
    subgraph Sources["Read-only sources"]
        R[Incident reports]
        TK[ServiceDesk tickets]
        PB[IR playbooks]
        AT[MITRE ATT&CK<br/>official list]
        AD[Threat advisories<br/>+ optional CISA KEV]
        EV[Organisation events]
    end
    MCP[["IRIS MCP server<br/>(stdio, read-only)"]]
    subgraph Crew["CrewAI crew - GPT-4o"]
        I[Ingestion agent]
        F[Forecaster agent<br/>+ LangChain ToT controller]
        V[Reviewer agent]
    end
    subgraph Memory
        VS[(ChromaDB<br/>OpenAI embeddings)]
        FB[(Feedback store)]
        TR[(Audit log)]
    end
    A((SOC analyst))
    C((CISO))
    TK & AT & AD & EV --> MCP
    MCP --> I & F
    R --> I
    PB --> VS
    I -- case --> VS
    I -- case --> F
    VS -- LangChain retriever --> F
    F -- claims + forecast --> V
    V -- rejected claims --> I & F
    F -- ToT nodes --> VS
    V -- drafts + routing --> A
    A -- approve / edit / reject --> FB
    A -- approved lessons --> VS
    A -- approved brief --> C
    I & F & V -.-> TR
```

The same `IRISPipeline` (`iris/orchestrator.py`) is driven by the web app (`api/` + `frontend/`), the CLI (`iris/cli.py`), the notebook and the evaluation harness.

## 1b. The analyst-facing layer (web app)

```mermaid
flowchart LR
    UI["React app<br/>Ask box, live trace,<br/>My read, all pages"] -- POST /api/ask --> API["FastAPI<br/>api/server.py"]
    API -- run in worker --> RT{{"Intent router<br/>iris/assistant.py"}}
    RT -- report --> P1["IRISPipeline.process_report<br/>(CrewAI crew)"]
    RT -- forecast --> P2["IRISPipeline.run_forecast<br/>(CrewAI crew, LangChain ToT)"]
    RT -- lookup --> LK["Lookup agent<br/>ChromaDB + ticket stats -> GPT-4o"]
    P1 & P2 --> EB[("Frozen evidence bundle")]
    EB --> MR["My read<br/>GPT-4o, no tools"]
    MR --> GR{"Guardrails<br/>source ids + numbers"}
    GR -- ok --> UI
    GR -- unsupported --> W["withheld<br/>(fail closed)"]
    TAPS["api/taps.py<br/>observe MCP tools, ChromaDB,<br/>CrewAI tool choices, GPT-4o calls"] -. Server-Sent Events .-> UI
```

| Piece | What it does |
|---|---|
| Intent router | A report (headings such as *Incident ID*, *Root cause*, or a long text) is detected by code; any other request goes to GPT-4o (`[IRIS:ROUTE]`), which returns `forecast` or `lookup` and the incident types mentioned. An invalid answer falls back to a keyword rule. Instruction-like text is never sent to the router. |
| Lookup agent | Code retrieves from ChromaDB (incidents, playbooks, ATT&CK, analyst lessons) and adds live ticket statistics for any incident type named, freezes them into an evidence bundle, then GPT-4o answers with a source id on every point (`[IRIS:LOOKUP]`). |
| My read | After a report or forecast, code builds an evidence bundle (case fields, quotes, similar incidents, recurring root causes, routing triggers; or forecasts and reasoning-tree nodes). GPT-4o returns a verdict, level (escalate / monitor / routine), summary, decision drivers, what it considered, what would change the verdict and assumptions (`[IRIS:MY_READ]`). |
| Guardrails (fail closed) | Points whose source id is not in the bundle, or that contain a number not in the bundle, are removed and logged as `guardrail_block`. If the verdict or summary has an unsupported number, or no decision driver survives, the whole read is withheld. A quarantined report is never sent to GPT-4o. |
| Live trace | `api/taps.py` wraps the MCP sources, the vector store, the CrewAI tools and the OpenAI client. They only observe; each call is streamed to the browser with its inputs, output and timing. |
| GPT-4o required | The API refuses to start runs without a key and the app shows a setup screen. A step that still falls back during a run (for example an outage) is listed as *degraded* on that run. |
| History | Each run (request, route, results, read, trace, tokens) is saved to `runtime/history/<run_id>.json` and can be reopened. |
| Models | `IRIS_MODELS` (default `gpt-4o,gpt-4o-mini`) feeds the model picker. With OpenRouter the names are `openai/gpt-4o` and `openai/gpt-4o-mini`; CrewAI receives `openai/openai/gpt-4o` because it strips the first provider prefix. |

## 2. Engine selection

The web app always uses the GPT-4o column. The fallback column is used by the automated tests, by the rules baseline of the evaluation, and for a single step if GPT-4o fails during a run (shown as *degraded*).

| Component | With `OPENAI_API_KEY` (OpenAI or OpenRouter) | Without a key (tests and baseline only) |
|---|---|---|
| Language model | GPT-4o (`OPENAI_MODEL`) | none |
| Orchestration | CrewAI crew (3 agents, sequential tasks) | the same Python agents called directly |
| Extraction and ATT&CK mapping | GPT-4o with evidence quotes, checked by guardrails | keyword rules (17-technique subset) |
| Tree-of-Thoughts thoughts | GPT-4o via LangChain `ChatOpenAI` | fixed explanation texts |
| P(True) | GPT-4o self-evaluation (token log-probabilities) | score-based proxy |
| Report narratives | GPT-4o prose from verified facts, numbers checked | template only |
| Embeddings | OpenAI `text-embedding-3-small` | local hashed bag-of-words |
| Live sources | MCP server | MCP server |

A run that starts with GPT-4o but loses it (outage, quota) falls back step by step and records the fallback in the case (`engine: rules (fallback)`) and in the audit log. Vector stores for different embedding models are kept apart (`runtime/chroma_<model>`), because their dimensions differ.

## 3. CrewAI layer (`iris/crew.py`)

| CrewAI agent | Role / goal | Tools (least privilege) |
|---|---|---|
| Incident Ingestion Analyst | Turn each report into a validated case mapped to ATT&CK | `ingest_report`, `lookup_attack_technique` (MCP) |
| Incident Trend Forecaster | Find similar incidents; explain changes before forecasting | `similar_incidents`, `ticket_stats` (MCP), `run_tree_of_thoughts_forecast` |
| Evidence Reviewer | Fact-check claims, recompute numbers, draft reports | `draft_post_incident_review`, `draft_executive_brief` |

* **Report flow:** Ingestion task → Forecaster task (similar incidents) → Reviewer task (draft PIR), `Process.sequential`.
* **Forecast flow:** Forecaster task (Tree of Thoughts) → Reviewer task (executive brief).
* The tools wrap the IRIS Python agents, so every guardrail runs whatever the model decides. The untrusted report text is **not** in any CrewAI prompt: the `ingest_report` tool reads it from the run state, screens it, and only then sends it to GPT-4o wrapped as untrusted data.
* After `kickoff()`, the orchestrator checks that each required tool ran and performs any missing step itself (counted as a CrewAI fallback in the metrics).

## 4. Agents

### Ingestion (`iris/agents/ingestion.py`)
1. Parse sections (markdown `## Root cause` or plain `Root cause:`); validate ID, date and required sections.
2. Screen for prompt injection. A flagged report is **quarantined**: never sent to GPT-4o, not indexed, routed to the analyst.
3. **GPT-4o extraction** (JSON): type, severity with a reason, affected assets, ATT&CK techniques each with an exact quote, and ID/date when the report states them. Guardrails:
   * technique IDs must be in the official ATT&CK Enterprise list (checked through MCP); revoked IDs are mapped to their replacements using MITRE's `revoked-by` links;
   * every quote must really appear in the report, otherwise the technique is dropped and flagged;
   * type and severity must be allowed values; disagreement with the rules engine is flagged for the analyst.
4. Find advisories published in the 90 days before the incident that share a technique (MCP).
5. Index five chunks per case in ChromaDB with metadata: type, date, severity, techniques, affected assets, reporting channel, source type, engine.

**Severity rubric** (used in the GPT-4o prompt and by the rules): Critical = encryption or major outage; High = confirmed compromise with business impact; Medium = contained compromise of one host/user; Low = no compromise.

### Forecaster: similar incidents (RAG)
* LangChain `Chroma` retriever (`similarity_search_with_score`) over the incidents collection, last 2 years, excluding the case itself, one best chunk per case, similarity ≥ `min_similarity` (0.15).
* Recurring root cause: the root-cause sections share at least two themes (for example *MFA gap* and *remote access / VPN*).
* Also retrieves the top 3 playbook chunks and top 3 ATT&CK techniques.

### Forecaster: Tree of Thoughts (`iris/tot_chain.py`)
Runs when a type changed noticeably (≥ 5 tickets and ≥ 25 % against the 3-month average).

```mermaid
flowchart TD
    Q["Why did this type change?"] --> L1
    subgraph L1["level1_generate: GPT-4o proposes 4 explanations + plausibility; tools give a quick prior"]
        H1[Real increase]
        H2[Reporting change]
        H3[Detection tool change]
        H4[Single source / duplicates]
    end
    L1 -->|level1_prune: keep top 2 = beam| L2["level2_test: Python tools via MCP,<br/>events, advisories, ChromaDB (incidents, tickets)"]
    L2 --> L3["level3_review: Reviewer fact-checks every claim<br/>(score x (0.5 + 0.5 x share verified))"]
    L3 --> D{"decide: best >= 0.75<br/>and lead >= 0.10?"}
    D -->|yes| C[Commit]
    D -->|close tie| E[Escalate both to analyst]
    D -->|below 0.75| N[Insufficient evidence:<br/>partial tree]
    C & E & N --> P["self_evaluate: GPT-4o P(True)"]
```

* Level-1 prior = 0.5 × tool prior + 0.5 × GPT-4o plausibility (tool prior only in fallback mode).
* Level-2 score = 0.35 × numbers + 0.25 × evidence + 0.25 × external confirmation + 0.15 × severity relevance.
* Budget: 4 branches, beam width 2, depth 3, at most 10 reasoning calls (9 used with GPT-4o: 2 + 4 + 2 + 1 for P(True)).
* Every node, score and pruned branch is stored in the ChromaDB `tot_nodes` collection and readable through the MCP tool `get_reasoning_tree`.

| Explanation | What the tools check |
|---|---|
| Real increase | Share of all tickets rose ≥ 15 % relative; severity-weighted volume up 20 %; fresh advisory; recent past incidents |
| Reporting change | Share within 15 % while total tickets rose > 20 %; tickets via new channels; channel launch or campaign in 45 days |
| Detection change | Tool rollout in the 60 days before the month |
| Single source | Busiest device explains ≥ 70 % of the excess; incident report and individual ticket chunks for that device |

**Forecast numbers.** Expected count depends on the selected explanation; `P(above average)` = P(N > 3-month average) for N ~ Poisson(expected).

**P(True).** GPT-4o sees the question, the evidence and the four candidate explanations (the samples), and answers (A) True or (B) False for the selected one with `logprobs`; P(True) = p(A) / (p(A) + p(B)). This is the self-evaluation method from the design document (Kadavath et al., 2022).

### Reviewer (`iris/agents/reviewer.py`)
A claim is **verified** only if it cites a source, every citation resolves (chunk, `ATTACK:`, fresh `ADV:`, `EVENT:`, `tool:`), every ATT&CK ID is valid, tool numbers recompute, and the cited source contains the required terms. GPT-4o then writes a short narrative for the PIR and a summary for the brief **from verified claims only**; text with a number that is not in those claims is discarded and logged as a guardrail block.

## 5. MCP server (`iris/mcp_server.py`)

| Group | Tools |
|---|---|
| ServiceDesk | `ticket_stats`, `device_concentration`, `new_channel_share`, `severity_profile`, `trend_slope`, `org_events` |
| MITRE ATT&CK | `lookup_attack_technique` |
| Threat feeds | `recent_advisories` |
| Knowledge (ChromaDB) | `search_incidents`, `get_reasoning_tree` |

All tools are read-only. The agents use one long-lived stdio session (`iris/sources.py`); if a call fails, the answer comes from the direct source and a fallback is counted. Any MCP host (Claude Code, Claude Desktop) can also connect to `python -m iris.mcp_server`.

## 6. Human oversight and routing

| Trigger (design document) | Implemented check |
|---|---|
| Weak evidence | No past incident above `min_similarity`; forecast with insufficient evidence |
| Low confidence | P(True) < 0.70 |
| Ambiguity | No ATT&CK technique mapped; Tree-of-Thoughts tie |
| High impact / policy | Critical severity; every post-incident review and executive brief |
| Security | Prompt-injection signal; input validation failure |

Risk level = severity points + 1 if high impact + 1 if P(True) < 0.70 (high ≥ 3). Items with no trigger and low/medium risk are auto-approved; everything else waits in the Review queue. Edits and rejections need a reason and go to the override log. Approved post-incident reviews are written to `analyst_notes` in ChromaDB.

## 7. Memory

| Memory | Where | Lifetime |
|---|---|---|
| Short-term: current case, reasoning steps, tool results | `RunMemory` (`iris/memory.py`) | Cleared after each run |
| Long-term: incidents, playbooks, techniques, tickets, analyst notes, ToT nodes | ChromaDB (`runtime/chroma_<embedding model>`) | Persistent |
| Long-term: review items, decisions, overrides, forecasts | `runtime/feedback.json` | Persistent |
| Audit log | `runtime/traces.jsonl` | Persistent, append-only |
