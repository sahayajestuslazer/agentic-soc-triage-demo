from pathlib import Path
import csv, random, datetime as dt

OUT = Path(__file__).parent / "data" / "alerts.csv"

RULES = [
    ("ET WEB_SERVER Apache Struts RCE", "high", 1),
    ("SSH Brute Force", "medium", 1),
    ("ET POLICY Suspicious User Agent", "low", 0),
    ("ET WEB_SERVER SQL Injection Attempt", "medium", 1),
    ("Malware Hash Seen", "high", 1),
    ("Port Scan", "low", 0)
]
SRC_IPS = ["203.0.113.10","203.0.113.99","198.51.100.50","192.0.2.2","192.0.2.33","198.51.100.77"]
DST = [("WEB01","10.0.0.5"),("DB01","10.0.0.10"),("DEV01","10.0.0.15"),
       ("HR-LAPTOP","10.0.0.20"),("ENG-LAPTOP","10.0.0.21")]

def main(n=30):
    t0 = dt.datetime(2025,9,1,9,0)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["alert_id","timestamp","src_ip","dst_ip","asset_id","rule","sev","desc","label"])
        for i in range(1, n+1):
            rule, sev, lbl = random.choice(RULES)
            src = random.choice(SRC_IPS)
            asset, dst = random.choice(DST)
            ts = t0 + dt.timedelta(minutes=i*3)
            desc = "Auto-generated event"
            if "Hash" in rule: desc = "File hash f00dbabe observed"
            if "SQL Injection" in rule: desc = "param=' OR 1=1 --"
            if "Suspicious User Agent" in rule: desc = "curl/7.29 from CI box"
            w.writerow([f"A{i}", ts.isoformat()+"Z", src, dst, asset, rule, sev, desc, lbl])

if __name__ == "__main__":
    main()
