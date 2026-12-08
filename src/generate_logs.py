import argparse
import random
from datetime import datetime, timedelta
from pathlib import Path
import pandas as pd

random.seed(42)

NORMAL_IPS = [f"192.168.1.{i}" for i in range(10, 40)]
ATTACK_IPS = ["10.10.10.10", "10.10.10.20", "10.10.10.30"]

def make_row(ts, ip, method, uri, status, req, resp, duration, user, port=443):
    return {
        "timestamp": ts.isoformat(),
        "src_ip": ip,
        "method": method,
        "uri": uri,
        "status": status,
        "request_bytes": req,
        "response_bytes": resp,
        "duration_ms": duration,
        "username": user,
        "dst_port": port,
    }

def generate(n_normal=4000, n_attack=700, out="data/security_logs.csv"):
    start = datetime.now() - timedelta(hours=6)
    rows = []

    # Normal traffic
    for _ in range(n_normal):
        ts = start + timedelta(seconds=random.randint(0, 6*3600))
        ip = random.choice(NORMAL_IPS)
        uri = random.choice(["/", "/home", "/products", "/search", "/api/items", "/profile"])
        method = random.choice(["GET", "GET", "GET", "POST"])
        status = random.choices([200, 201, 204, 400, 404], weights=[70, 10, 5, 5, 10])[0]
        req = random.randint(200, 3000)
        resp = random.randint(500, 30000)
        duration = max(5, int(random.gauss(120, 45)))
        user = random.choice(["alice", "bob", "carol", "david", "guest"])
        rows.append(make_row(ts, ip, method, uri, status, req, resp, duration, user))

    # Brute force: many 401s from one source
    for i in range(n_attack // 3):
        ts = start + timedelta(seconds=random.randint(0, 6*3600))
        ip = random.choice(ATTACK_IPS[:2])
        rows.append(make_row(
            ts, ip, "POST", "/login", 401,
            random.randint(350, 1000), random.randint(250, 700),
            random.randint(20, 180), random.choice(["admin", "root", "alice"])
        ))

    # Data exfiltration: huge responses
    for i in range(n_attack // 3):
        ts = start + timedelta(seconds=random.randint(0, 6*3600))
        ip = ATTACK_IPS[2]
        rows.append(make_row(
            ts, ip, "GET", random.choice(["/api/export", "/download", "/backup"]),
            200, random.randint(500, 5000), random.randint(1_000_000, 10_000_000),
            random.randint(50, 500), random.choice(["alice", "bob", "admin"])
        ))

    # Payload/request-size anomalies
    for i in range(n_attack - 2*(n_attack // 3)):
        ts = start + timedelta(seconds=random.randint(0, 6*3600))
        ip = random.choice(ATTACK_IPS)
        rows.append(make_row(
            ts, ip, "POST", random.choice(["/api/upload", "/api/query", "/search"]),
            random.choice([200, 400, 413]), random.randint(500_000, 5_000_000),
            random.randint(300, 5000), random.randint(100, 2000),
            random.choice(["guest", "admin"])
        ))

    df = pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)
    print(f"Generated {len(df):,} logs -> {out}")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--normal", type=int, default=4000)
    p.add_argument("--attack", type=int, default=700)
    p.add_argument("--out", default="data/security_logs.csv")
    args = p.parse_args()
    generate(args.normal, args.attack, args.out)
