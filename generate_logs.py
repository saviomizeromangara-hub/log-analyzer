import random
from datetime import datetime, timedelta

attackers = ["203.0.113.5", "198.51.100.23", "203.0.113.77"]
users = ["root", "admin", "test", "ubuntu", "oracle"]
t = datetime(2026, 12, 16, 10, 0, 0)
lines = []

for _ in range(60):
    t += timedelta(seconds=random.randint(1, 20))
    ip = random.choice(attackers)
    user = random.choice(users)
    prefix = "invalid user " if user in ("admin", "test", "oracle") else ""
    lines.append(
        f"{t:%b %d %H:%M:%S} srv sshd[{random.randint(1000, 9999)}]: "
        f"Failed password for {prefix}{user} from {ip} "
        f"port {random.randint(30000, 60000)} ssh2"
    )

lines.append(
    f"{t + timedelta(seconds=5):%b %d %H:%M:%S} srv sshd[2000]: "
    "Accepted password for root from 203.0.113.5 port 44444 ssh2"
)
lines.append("Dec 16 10:30:00 srv sshd[1200]: Accepted password for savio from 192.168.1.10 port 50000 ssh2")
lines.append("Dec 16 10:45:12 srv sshd[1201]: Failed password for savio from 192.168.1.10 port 50001 ssh2")

with open("sample_auth.log", "w") as f:
    f.write("\n".join(lines) + "\n")