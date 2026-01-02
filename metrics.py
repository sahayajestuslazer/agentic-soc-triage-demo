from collections import Counter

def classification_report(truth, pred):
    assert len(truth) == len(pred)
    tp = sum(1 for t,p in zip(truth,pred) if t==1 and p==1)
    tn = sum(1 for t,p in zip(truth,pred) if t==0 and p==0)
    fp = sum(1 for t,p in zip(truth,pred) if t==0 and p==1)
    fn = sum(1 for t,p in zip(truth,pred) if t==1 and p==0)
    prec = tp / (tp + fp) if (tp+fp)>0 else 0.0
    rec  = tp / (tp + fn) if (tp+fn)>0 else 0.0
    f1   = (2*prec*rec)/(prec+rec) if (prec+rec)>0 else 0.0
    return {"tp":tp,"tn":tn,"fp":fp,"fn":fn,"precision":prec,"recall":rec,"f1":f1}

def simulate_mttr(decisions, truth):
    """
    Simulate 'time to triage' in minutes:
    - Close: 2 min
    - Escalate: 8 min
    Missed true positives incur hidden cost (+15)
    """
    total = 0
    for d,t in zip(decisions, truth):
        total += 2 if d==0 else 8
        if t==1 and d==0:
            total += 15
    return total / len(decisions)

def governance_metrics(audit_path="audit_log.txt"):
    # % allowed actions; trace coverage = steps logged / actions
    try:
        with open(audit_path, encoding="utf-8") as f:
            lines = f.readlines()
        actions = [ln for ln in lines if "ACTION=" in ln]
        steps   = [ln for ln in lines if "STEP=" in ln]
        allowed = sum("ALLOWED=True" in ln for ln in actions)
        return {
            "actions": len(actions),
            "allowed_actions": allowed,
            "allowed_ratio": (allowed/len(actions)) if actions else 1.0,
            "trace_coverage": (len(steps)/(len(actions)+1e-6))
        }
    except FileNotFoundError:
        return {"actions":0, "allowed_actions":0, "allowed_ratio":1.0, "trace_coverage":0.0}
