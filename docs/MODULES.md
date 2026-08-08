# Modules (10 total — matches the "Module Description" slide)

Each module below maps to one file (or small set of files) in `backend/`, so you
can build and demo them one at a time instead of all at once.

| # | Module | What it does | Where it lives |
|---|--------|--------------|-----------------|
| 1 | User Authentication & Access Control | Login/signup, JWT tokens, role check (analyst vs admin) | `backend/auth/` |
| 2 | Security Log Collection | Loads log/network records (from dataset files, or a CSV upload) into the DB | `backend/modules/log_collection.py` |
| 3 | AI Threat Detection | Trained ML model scores each log record as normal / attack + type | `backend/ml/`, `backend/modules/threat_detection.py` |
| 4 | Attack Investigation & Threat Intelligence | Builds a graph (NetworkX) of which hosts talked to which, traces the path of a flagged attack, **then an LLM agent explains the finding in natural language** | `backend/modules/attack_investigation.py` + `backend/agents/investigation_agent.py` |
| 5 | Response Simulation Engine | Scores 2-3 candidate response actions (block IP / isolate host / do nothing) by risk vs. disruption | `backend/modules/response_simulation.py` |
| 6 | Autonomous Decision-Making | Picks the lowest-risk action; decides auto-execute vs. escalate to a human, **then an LLM agent explains why that choice was made** | `backend/modules/decision_engine.py` + `backend/agents/decision_agent.py` |

### Why the LLM only explains, and doesn't decide

The graph traversal (Module 4) and the auto/escalate rule (Module 6) stay
deterministic, rule-based Python — that part must be predictable and testable
since it can trigger a real action. The LLM agents sit *on top* of those
results and only add a written explanation, grounded strictly in the data
they're given (they're instructed never to invent hosts, scores, or
alternatives). This is what makes the system "agentic" rather than a fixed
pipeline, without letting an LLM's variable judgment control a security
action — a distinction worth stating explicitly in your report, since it's
exactly the kind of design question a review panel is likely to probe.

Set `ANTHROPIC_API_KEY` in `.env` to enable this. Without a key, both agents
fall back to a plain template so the rest of the pipeline still runs for a demo.
| 7 | Automated Incident Response | Executes the low-risk action automatically (simulated — e.g. marks IP as blocked in DB) | `backend/modules/incident_response.py` |
| 8 | Human-in-the-Loop Approval | Queues high-risk decisions for analyst approval via the dashboard | `backend/modules/human_approval.py` |
| 9 | Incident Report Generation | Writes a plain-language summary of what happened, path, and action taken | `backend/modules/report_generator.py` |
| 10 | Interactive Security Dashboard | React + TypeScript + Vite app — shows alerts, pending approvals, reports | `frontend/src/` |

Modules 3-9 are chained together by `backend/agents/crew_setup.py`, which uses CrewAI
to run them as a pipeline: **Detection → Investigation → Simulation → Decision → (Auto
Response or Human Approval) → Report**. This is the "multi-agent" part of the system —
each stage is a CrewAI agent with one job, passing its output to the next.

## Suggested build order

1. Module 2 (log collection) + Module 3 (detection) — get one dataset loading and a model
   giving predictions. This is your first working milestone.
2. Module 4 (investigation) — NetworkX graph from a handful of flagged records.
3. Modules 5 + 6 (simulation + decision) — simple scoring functions, no ML needed here.
4. Module 7 + 8 (response + approval) — just DB status updates at this stage, no real
   network actions.
5. Module 9 (report) — string template is enough; add an LLM call later if you want it
   to sound more natural.
6. Module 10 (dashboard) — build last, once there's real data from 1-5 to display.
7. Module 1 (auth) — can be built any time; doesn't block the others. Many teams do it
   last since it's the least novel part.

## Datasets required

| Dataset | Used for | Get it from |
|---|---|---|
| **CICIDS2017** (primary) | Training the Module 3 detection model — labeled normal/attack network flow | Canadian Institute for Cybersecurity (UNB) website — search "CICIDS2017 download" |
| **UNSW-NB15** (secondary, optional) | Second benchmark to validate the model isn't overfit to one dataset | UNSW Canberra Cyber website |
| **Sysmon / Windows Event Logs sample** (optional) | Gives Module 4 host-level fields (process, user, host) for a more convincing attack graph | Any public Sysmon sample log set (e.g. on GitHub — search "sysmon sample logs") |

Start with CICIDS2017 alone — it's enough to build and demo the whole pipeline. Add the
others only if your guide specifically wants multi-dataset validation.

## Apps / tools to install

- Python 3.11+, pip, a virtual environment
- VS Code (or Antigravity / any IDE)
- Git
- Everything else is in `requirements.txt` — no Docker, Wazuh, or Elasticsearch needed
  for this scope.
