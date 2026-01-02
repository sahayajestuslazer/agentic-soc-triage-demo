# triage_run.py — with CLI flag for LLM toggle
import csv
import os
import sys
import argparse
from pathlib import Path
from datetime import datetime

from tools import load_alerts, load_assets, load_threat_intel, enrich_alert
from rules import baseline_triage
from metrics import classification_report, simulate_mttr, governance_metrics
from governance import policy_gate

# --- Parse CLI arguments ---
parser = argparse.ArgumentParser(description="SOC Triage Demo")
parser.add_argument("--no-llm", action="store_true", help="Force baseline mode (disable LLM)")
args = parser.parse_args()

# --- Try to import agents.py only if not disabled ---
USE_LLM = False
LLM_MODEL = ""
if not args.no_llm:
    try:
        from agents import llm_triage
        USE_LLM = True
        LLM_MODEL = os.environ.get("MODEL", "mistral")
    except Exception:
        USE_LLM = False

# --- Run metadata ---
RUN_TS = datetime.utcnow().isoformat() + "Z"

OUT_DIR = Path(__file__).parent
RES_CSV = OUT_DIR / "triage_results.csv"


def decide(enriched):
    """Return ((baseline_dec, baseline_rat), (agent_dec, agent_rat))."""
    b_dec, b_rat = baseline_triage(enriched)
    if USE_LLM:
        a_dec, a_rat = llm_triage(enriched)
    else:
        a_dec, a_rat = b_dec, "LLM disabled; using baseline."
    return (b_dec, b_rat), (a_dec, a_rat)


def write_rows_append(rows, path: Path):
    """Append rows to CSV; write header only if file is empty or missing."""
    need_header = not path.exists() or path.stat().st_size == 0
    with open(path, "a", newline="", encoding="utf-8") as f:
        fieldnames = list(rows[0].keys())
        w = csv.DictWriter(f, fieldnames=fieldnames)
        if need_header:
            w.writeheader()
        w.writerows(rows)


def main():
    # Governance: log data reads (policy gate enforces read-only scope)
    policy_gate("read_alerts", {})
    policy_gate("read_asset_db", {})
    policy_gate("read_threat_intel", {})

    alerts = load_alerts()
    assets = load_assets()
    ti = load_threat_intel()

    out_rows = []
    truth = []
    base_preds, agent_preds = [], []

    for al in alerts:
        enr = enrich_alert(al, assets, ti)
        (b_dec, b_rat), (a_dec, a_rat) = decide(enr)

        out_rows.append({
            # --- run metadata ---
            "run_ts": RUN_TS,
            "llm_enabled": int(USE_LLM),
            "llm_model": LLM_MODEL,

            # --- original alert fields ---
            **al,

            # --- enrichment snapshot ---
            "asset_owner": enr.get("asset_owner", ""),
            "asset_crit": enr.get("asset_crit", ""),
            "asset_tags": enr.get("asset_tags", ""),
            "ti_malicious_src": int(bool(enr.get("ti_malicious_src", False))),
            "ti_malicious_hash": int(bool(enr.get("ti_malicious_hash", False))),
            "ti_sig_info": enr.get("ti_sig_info", ""),

            # --- decisions & rationales ---
            "decision_baseline": b_dec,
            "rationale_baseline": b_rat,
            "decision_agent": a_dec,
            "rationale_agent": a_rat,
        })

        truth.append(al["label"])
        base_preds.append(b_dec)
        agent_preds.append(a_dec)

    # Append results instead of overwriting
    write_rows_append(out_rows, RES_CSV)

    # Metrics summary (printed to console)
    base_m = classification_report(truth, base_preds)
    agent_m  = classification_report(truth, agent_preds)
    base_mttr = simulate_mttr(base_preds, truth)
    agent_mttr  = simulate_mttr(agent_preds, truth)
    gov_m     = governance_metrics()

    print("\n=== Run Metadata ===")
    print({"run_ts": RUN_TS, "llm_enabled": USE_LLM, "llm_model": LLM_MODEL})

    print("\n=== Classification (Baseline) ===")
    print(base_m)
    print("Simulated MTTR (min):", round(base_mttr, 2))

    print("\n=== Classification (Agent) ===")
    print(agent_m)
    print("Simulated MTTR (min):", round(agent_mttr, 2))

    print("\n=== Governance ===")
    print(gov_m)

    print(f"\nAppended {len(out_rows)} rows to: {RES_CSV}")
    print("Audit log:", (OUT_DIR / 'audit_log.txt'))


if __name__ == "__main__":
    main()
