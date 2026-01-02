from datetime import datetime
from pathlib import Path

LOG = Path(__file__).parent / "audit_log.txt"

ALLOWED_ACTIONS = {"read_asset_db", "read_threat_intel", "read_alerts", "propose_triage"}

def policy_gate(action_name: str, meta: dict) -> bool:
    """Deny anything beyond read-only triage."""
    allowed = action_name in ALLOWED_ACTIONS
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{datetime.utcnow().isoformat()}Z | ACTION={action_name} | ALLOWED={allowed} | META={meta}\n")
    return allowed

def log_reasoning(step: str, detail: str):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{datetime.utcnow().isoformat()}Z | STEP={step} | DETAIL={detail}\n")
