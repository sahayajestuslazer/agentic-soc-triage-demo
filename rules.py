def baseline_triage(enriched):
    """
    Simple deterministic policy → returns (decision, rationale).
    decision: 1=escalate, 0=close
    """
    sev = enriched["sev"].lower()
    crit = enriched.get("asset_crit", "unknown").lower()

    # Threat intel hits → escalate
    if enriched.get("ti_malicious_src") or enriched.get("ti_malicious_hash"):
        return 1, "Threat intel hit (malicious source/hash)."

    # Critical assets + high severity
    if sev == "high" and crit in ("high", "critical"):
        return 1, "High severity on high/critical asset."

    # Known high-risk signatures
    if "RCE" in enriched["rule"] or "SQL Injection" in enriched["rule"]:
        return 1, "High-risk signature category."

    # Low severity + dev/CI endpoints → close
    if sev == "low" and ("dev" in enriched.get("asset_tags", "") or "ci" in enriched.get("asset_tags", "")):
        return 0, "Low severity on dev/CI asset."

    # Default: close low/medium, escalate high
    return (1, "Default: escalate high") if sev == "high" else (0, "Default: close low/medium")
