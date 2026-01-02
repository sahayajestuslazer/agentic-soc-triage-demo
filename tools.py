import csv, json
from pathlib import Path

DATA = Path(__file__).parent / "data"

def load_alerts():
    rows = []
    with open(DATA/"alerts.csv", newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            r["label"] = int(r["label"])
            rows.append(r)
    return rows

def load_assets():
    rows = {}
    with open(DATA/"assets.csv", newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            rows[r["asset_id"]] = r
    return rows

def load_threat_intel():
    with open(DATA/"threat_intel.json", encoding="utf-8") as f:
        return json.load(f)

def enrich_alert(alert, assets, ti):
    """Return an enriched dict (does not modify input)."""
    a = dict(alert)
    asset = assets.get(alert["asset_id"], {})
    a["asset_owner"] = asset.get("owner", "unknown")
    a["asset_crit"]  = asset.get("business_criticality", "unknown")
    a["asset_tags"]  = asset.get("tags", "")
    a["ti_malicious_src"] = alert["src_ip"] in ti.get("malicious_ips", [])
    a["ti_sig_info"] = ti.get("signatures", {}).get(alert["rule"], "")
    a["ti_malicious_hash"] = ("hash" in alert["desc"].lower()
                              and any(h in alert["desc"] for h in ti.get("malicious_hashes", [])))
    return a
