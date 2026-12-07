# How the design evolved

The capstone design document set out the problem, the three-agent architecture, the technology stack (GPT-4o, CrewAI, LangChain, ChromaDB with OpenAI embeddings, MCP), Tree of Thoughts, retrieval, guardrails and the evaluation plan. This page records how the implementation got there, what changed and why.

## Stage 1: rules-only baseline

The first build implemented the full pipeline (three agents, retrieval, Tree of Thoughts with beam search, Reviewer, guardrails, human review, evaluation) with deterministic rules and local embeddings, and no LLM. The aim was a fully testable baseline with exact, repeatable numbers before adding a model. Its results are kept in `evaluation/results_rules_v1/` and `samples/outputs_rules_v1/`.

Two lessons from this stage changed the system:

1. **Escalation threshold tuned after the baseline run.** The design said the 15-30 % escalation band would be revisited after a baseline run. With `min_similarity` = 0.20, 73 % of cases were escalated (8 for weak evidence); a sweep showed 0.15 gives 27 %. Results from that first run are in `evaluation/results_baseline_0.20/`. Caveat: tuned on the same 15 reports.
2. **A citation bug found by the independent checker.** "Similar incident" lines quoted a date and type but cited whichever section matched, which did not contain the date. The Reviewer only checked the case ID. The fix cites the case record and checks the date; groundedness returned to 1.0.

The baseline also measured the limit of rules: mapping F1 1.00 on the synthetic reports it was written for, **0.00 on reworded reports** and **0.22 on AnnoCTR** (33 real threat reports with expert labels). That evidence motivated stage 2.

## Stage 2: the design document's stack

| Design document | Stage 2 implementation |
|---|---|
| GPT-4o for the three agents | One GPT-4o configuration shared by the OpenAI SDK, LangChain and CrewAI (`iris/llm.py`) |
| CrewAI assigns roles, goals and tasks | Three CrewAI agents with sequential tasks and least-privilege tools (`iris/crew.py`) |
| LangChain (LCEL) as ToT controller | `iris/tot_chain.py`: six Runnables (generate, prune, test, review, decide, self-evaluate) |
| OpenAI embedding model | `text-embedding-3-small`; LangChain `Chroma` retriever over the same collections |
| MCP for ServiceDesk, ATT&CK, threat feeds | Agents call the IRIS MCP server through a persistent stdio session (`iris/sources.py`) |
| "MCP server + ChromaDB stores nodes, scores and pruned branches" | `tot_nodes` collection + MCP tool `get_reasoning_tree` |
| Metadata incl. affected asset; tickets one per chunk; playbooks 300-500 tokens | Added `affected_assets`; 1,318 ticket chunks; playbooks packed by section up to ~500 tokens |
| ATT&CK IDs checked against the official list | Full official Enterprise list (v20.1, 706 techniques) with MITRE's revoked-by links |
| P(True) self-evaluation | GPT-4o answers True/False for the selected explanation; probability from token log-probabilities |
| Kaggle and AnnoCTR datasets | Loaders for both Kaggle datasets; AnnoCTR downloaded as a real-world mapping benchmark |
| Robustness to prompt wording, tokens used, fallback success | Added to the evaluation harness |

### Decisions made during stage 2

* **CrewAI agents use guarded tools.** Letting GPT-4o free-write cases or reports would bypass the guardrails. Instead each CrewAI agent calls tools that wrap the Python agents, so citation checks, number checks and ATT&CK validation always run. The orchestrator verifies afterwards that every required step happened.
* **The report text stays out of CrewAI prompts.** CrewAI agents only receive a key to the report; the ingest tool screens the text first and sends it to GPT-4o wrapped as untrusted data. A quarantined report never reaches GPT-4o at all.
* **GPT-4o extraction must quote its evidence.** A technique without a quote that appears in the report is discarded. This turns the design's "required citations" rule into a check on the model's own output.
* **The rules engine stays as a fallback.** It gives a step-by-step fallback during an outage (measured as fallback success) and provides the comparison baseline. (Stage 2 also let the app run without a key; stage 3 removed that, see below.)
* **Retired ATT&CK IDs are translated, not rejected.** ATT&CK v20 revoked some techniques (for example T1562 → T1685). GPT-4o and AnnoCTR both use older IDs, so IRIS follows MITRE's revoked-by links.
* **Testing without network access to OpenAI.** The development environment could not reach the OpenAI API, so the GPT-4o path was tested end to end against a local fake GPT-4o (`tests/fake_openai/server.py`) that speaks the OpenAI protocol (JSON mode, log-probabilities, tool calls, embeddings) and can misbehave on purpose (invalid IDs, invented quotes, invented numbers, outages). The real GPT-4o evaluation is run with `python -m evaluation.evaluate --mode gpt4o`.

## Stage 3: making GPT-4o's work visible (FastAPI + React)

Stage 2 used GPT-4o throughout, but the Streamlit pages showed mostly tables, and the offline fallback made the language model look optional. Reviewing how other agentic systems present their work showed what was missing: the analyst could not see the model reason. Stage 3 changed the interface, not the agents.

| Change | Why |
|---|---|
| FastAPI server (`api/`) and React app (`frontend/`) replace the Streamlit pages | A request/response API with streaming fits an agent that works for tens of seconds; the old screenshots are kept in `docs/screenshots/` as the stage-2 UI |
| One **Ask** box with an **intent router** (code first, then GPT-4o) and a **Lookup agent** | The analyst asks in plain English instead of choosing a page |
| **Live trace** over Server-Sent Events | Every MCP tool call, ChromaDB retrieval, CrewAI tool choice and GPT-4o call is visible with inputs, outputs and timing |
| **IRIS analysis**: GPT-4o's verdict from a frozen evidence bundle, every point cited | Makes the model's judgement explicit and checkable; code gathers, GPT-4o reasons, guardrails check |
| **Fail-closed** guardrails on the read and on lookups | A point with an unknown source or number is removed; an unsupported verdict is withheld, never shown partially |
| **GPT-4o required** by the app; OpenRouter supported; model picker (GPT-4o / GPT-4o-mini) | The design specifies GPT-4o; the rules engine remains only for tests and the evaluation baseline |
| History of runs; review items for briefs and forecasts supersede older pending copies | Re-running the forecast no longer leaves duplicate briefs in the queue |

One fix came out of testing OpenRouter: CrewAI strips the first provider prefix from a model name, so `openai/gpt-4o` reached OpenRouter as `gpt-4o`. IRIS now passes `openai/openai/gpt-4o` to CrewAI when the model name already has a prefix (`LLMClient.crew_llm`).

## Stage 4: closing the rejection loop, and a simpler interface

User testing of the demo produced two changes:

* **Rejection became a real feedback loop.** Originally a rejected post-incident review was only recorded. Now the rejection reason is saved to the analyst-notes collection as a lesson, the Reviewer agent redrafts the report to address the reason (under the usual guardrail: no number may appear that was not in the rejected draft; if GPT-4o is unavailable the loop fails closed and returns the draft annotated with the feedback), and the revised draft re-enters the review queue as a new pending item. Every step is audit-logged.
* **The interface was pared down for the demo.** The sample-loader button, suggested questions, sidebar model picker, system-details panel, demo-reset button, sidebar section headings and two secondary panels (the all-incident-types table and the in-app evaluation report) were removed; samples are pasted from `samples/new_reports/`, the model is set in `.env`, and a reset is `python -m iris.cli reset`. The sidebar now carries the full system name.

## Still different from the design document

* **The four explanation types are fixed.** GPT-4o words and rates them, but cannot propose a new type, so every branch can be tested by a matching Python tool.
* **Advisory mode** (the analyst approves every output at first) is not a switch yet; every PIR and executive brief already needs approval.
* **The Kaggle data is not bundled** (licence and account requirements); loaders convert it when downloaded.

## Lessons

* Building a rules baseline first made the evaluation harness trustworthy before any model was added, and gave the GPT-4o engine a measured target.
* Independent checks matter: a second, simpler checker caught a bug the Reviewer had approved.
* Guardrails should check the model's output, not just its input: quotes, IDs and numbers produced by GPT-4o are all verified before anything is saved or shown.
