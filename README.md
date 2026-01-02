# agentic-soc-triage-demo

A self-contained SOC triage micro-demo that compares deterministic rule-based triage
against an LLM-assisted agent (local Ollama) for Tier-1 alert handling. The system
operates entirely on **synthetic, offline data** and focuses on decision quality,
explainability, and governance rather than live response.

The agent produces structured triage decisions:
- `escalate` for alerts that warrant analyst investigation
- `close` for alerts likely to be benign

No live systems, exploits, or remediation actions are involved.

---

## What This Demonstrates

This repository showcases practical skills in security engineering and applied AI:

- SOC-style alert triage with enrichment
- Deterministic baseline rules vs LLM-assisted reasoning
- Structured LLM outputs with concise rationales
- Policy-gated agent execution
- Append-only audit logging for observability
- Reproducible evaluation with synthetic data

---

## Repository Structure

```text
agentic-soc-triage-demo/
├─ data/
│  ├─ alerts.csv            # synthetic alerts
│  ├─ assets.csv            # asset inventory (criticality, owner)
│  └─ threat_intel.csv      # lightweight threat-intel signals
├─ triage_run.py            # main runner (baseline + agent modes)
├─ rules.py                 # deterministic SOC baseline rules
├─ agents.py                # LLM-assisted triage agent (Ollama HTTP)
├─ governance.py            # policy gate + audit logging
├─ metrics.py               # precision/recall/F1 + simulated MTTR
├─ synthetic_data.py        # synthetic alert generator
├─ tools.py                 # shared utilities
├─ requirements.txt
└─ README.md
```

Generated outputs such as result CSVs and audit logs are intentionally excluded from
version control and can be regenerated locally.

---

## Installation

Create a Python environment and install dependencies:

```bash
pip install -r requirements.txt
```

---

## Optional: Enable the LLM Agent (Local Ollama)

The demo runs in baseline-only mode by default. To enable the LLM-assisted agent:

1. Install Ollama for your OS
2. Pull a model (example: Mistral)

```bash
ollama pull mistral
```

3. Start the model once

```bash
ollama run mistral
```

The agent communicates with Ollama via the local HTTP endpoint
`http://localhost:11434`.

---

## Running the Demo

### Baseline-only triage
```bash
python triage_run.py --no-llm
```

### LLM-assisted triage
```bash
python triage_run.py
```

The runner writes:
- `triage_results.csv` — appended results per run
- `audit_log.txt` — append-only audit trail of policy-gated actions

---

## Metrics

The evaluation reports:
- **Precision, Recall, F1** for baseline and agent decisions
- **Simulated MTTR (minutes)** using a fixed cost model per outcome

MTTR is simulated to connect triage quality to operational impact; no real SOC
response actions are executed.

---

## Governance and Safety

This project is analysis-only:

- The agent proposes decisions but performs no actions
- A policy gate restricts allowed operations
- All agent activity is logged for auditability

The design models how agentic AI can be safely constrained in SOC workflows.

---

## License

MIT License.
