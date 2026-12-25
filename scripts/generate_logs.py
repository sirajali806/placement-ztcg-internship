import argparse, datetime as dt, json, random
from pathlib import Path

def generate_events(count, seed):
    rng = random.Random(seed)
    base = dt.datetime(2026, 12, 25, 0, 0, 0, tzinfo=dt.timezone.utc)
    users = ['alice', 'bob', 'charlie', 'dana', 'svc-billing']
    normal_ips = ['198.51.100.10', '198.51.100.14', '198.51.100.22']
    attacker_ips = ['203.0.113.77', '203.0.113.88']
    rows = []
    for i in range(count):
        ts = (base + dt.timedelta(seconds=i * 15)).isoformat()
        r = rng.random()
        if r < 0.70:
            row = {'timestamp': ts, 'category': 'api_access', 'outcome': 'success', 'user': rng.choice(users), 'src_ip': rng.choice(normal_ips), 'method': 'GET', 'path': f'/api/v1/projects/{rng.randint(100, 120)}', 'status': 200, 'seed': seed}
        elif r < 0.88:
            row = {'timestamp': ts, 'category': 'auth', 'outcome': 'failure', 'reason': 'invalid_credentials', 'user': rng.choice(['alice', 'admin', 'root']), 'src_ip': rng.choice(attacker_ips), 'method': 'POST', 'path': '/api/v1/auth/login', 'status': 401, 'seed': seed}
        else:
            row = {'timestamp': ts, 'category': 'api_probe', 'outcome': 'denied', 'probe_type': 'idor', 'user': rng.choice(['bob', 'charlie']), 'src_ip': rng.choice(attacker_ips), 'method': 'GET', 'path': f'/api/v1/invoices/{rng.randint(9000, 9999)}', 'status': 403, 'seed': seed}
        rows.append(row)
    return rows

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--count', type=int, default=200)
    p.add_argument('--seed', type=int, default=42)
    p.add_argument('--out', type=Path, default=Path('artifacts/siem_logs.jsonl'))
    a = p.parse_args()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    rows = generate_events(a.count, a.seed)
    with a.out.open('w', encoding='utf-8') as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True) + '\n')
    print(f'Wrote {len(rows)} events to {a.out} (seed={a.seed})')

if __name__ == '__main__':
    main()
