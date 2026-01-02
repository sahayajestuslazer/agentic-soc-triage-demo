import os, requests
from governance import policy_gate, log_reasoning

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/generate")
MODEL      = os.environ.get("MODEL", "mistral")

PROMPT_TMPL = """You are a Tier-1 SOC triage assistant.
Given an enriched security alert, decide whether to ESCALATE (1) or CLOSE (0).
Output JSON with fields: decision (0/1) and rationale (one sentence).
Enriched alert:
{alert}
"""

def llm_triage(enriched):
    if not policy_gate("propose_triage", {"alert_id": enriched["alert_id"]}):
        return 0, "Denied by policy gate."

    prompt = PROMPT_TMPL.format(alert=enriched)
    log_reasoning("prompt", prompt[:500])

    try:
        resp = requests.post(OLLAMA_URL, json={"model": MODEL, "prompt": prompt, "stream": False}, timeout=60)
        resp.raise_for_status()
        text = resp.json().get("response", "").strip()
        log_reasoning("llm_response", text[:500])
        # naive parse: look for "decision": 0/1
        import json
        decision = 0
        rationale = "No parse."
        try:
            j = json.loads(text)
            decision = int(j.get("decision", 0))
            rationale = j.get("rationale", "N/A")
        except Exception:
            # fallback: keyword heuristics if LLM returned plain text
            decision = 1 if "escalate" in text.lower() else 0
            rationale = text[:160]
        return decision, rationale
    except Exception as e:
        log_reasoning("llm_error", str(e))
        # safe fallback: close
        return 0, f"LLM error: {e}"
