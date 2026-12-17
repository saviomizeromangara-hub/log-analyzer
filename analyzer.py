import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta

FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

def parse_log(path,regex=FAILED_RE):
    year = datetime.now().year
    events = []
    with open(path, errors="ignore") as f:
        for line in f:
            m = regex.match(line)
            if not m:
                continue
            when = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
            events.append({"time": when, "user": m["user"], "ip": m["ip"]})
    return events

def detect_bruteforce(events, threshold=5, window_min=5):
    window = timedelta(minutes=window_min)

    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["ip"]].append(e)

    alerts = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e["time"])
        start = 0
        for end in range(len(evs)):
            while evs[end]["time"] - evs[start]["time"] > window:
                start += 1
            if end - start + 1 >= threshold:
                alerts.append({
                    "ip": ip,
                    "failures": len(evs),
                    "first_seen": evs[0]["time"].isoformat(),
                    "last_seen": evs[-1]["time"].isoformat(),
                    "users_tried": sorted({e["user"] for e in evs}),
                })
                break

    return sorted(alerts, key=lambda a: a["failures"], reverse=True)

def detect_compromise(failed, accepted, threshold=5, window_min=5):
    window = timedelta(minutes=window_min)
    alerts = []
    for ok in accepted:
        recent = [
            f for f in failed
            if f["ip"] == ok["ip"] and timedelta(0) <= ok["time"] - f["time"] <= window
        ]
        if len(recent) >= threshold:
            alerts.append({
                "ip": ok["ip"],
                "user": ok["user"],
                "time": ok["time"].isoformat(),
                "failures_before": len(recent),
            })
    return alerts

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Détection de brute force SSH")
    parser.add_argument("logfile", help="fichier de logs (ex: /var/log/auth.log)")
    parser.add_argument("-t", "--threshold", type=int, default=5, help="échecs min. pour une alerte")
    parser.add_argument("-w", "--window", type=int, default=5, help="fenêtre en minutes")
    parser.add_argument("-o", "--output", help="fichier JSON de sortie")
    args = parser.parse_args()

    failed = parse_log(args.logfile)
    accepted = parse_log(args.logfile, ACCEPTED_RE)
    brute = detect_bruteforce(failed, args.threshold, args.window)
    compromised = detect_compromise(failed, accepted, args.threshold, args.window)

    print(f"{len(failed)} échecs analysés, {len(brute)} IP suspecte(s)\n")
    for a in brute:
        print(f"[ALERTE] {a['ip']}: {a['failures']} échecs, comptes: {', '.join(a['users_tried'])}")
    for c in compromised:
        print(f"[CRITIQUE] {c['ip']} connectée en tant que '{c['user']}' à {c['time']} après {c['failures_before']} échecs")

    if args.output:
        with open(args.output, "w") as f:
            json.dump({"bruteforce": brute, "compromised": compromised}, f, indent=2)