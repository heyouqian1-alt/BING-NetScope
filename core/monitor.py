from dataclasses import dataclass, field

from core.network import U


@dataclass
class Monitor:
    last: tuple | None = None
    due: float = 0
    ttl: float = 0
    failures: int = 0
    changed_streak: int = 0
    pool_net: dict | None = None
    pool_ips: set[str] = field(default_factory=set)

    def check(self, now, net, ip):
        token = (net, ip)
        if ip == U:
            self.failures += 1
            if self.failures >= 2:
                self.last = None
            return "OFFLINE"
        self.failures = 0
        if (
            self.pool_net == net
            and ip in self.pool_ips
            and self.changed_streak > 0
            and now < self.ttl
        ):
            return "CACHED"
        if token != self.last or now >= self.ttl:
            self.last = None
            return "SCAN" if now >= self.due else "WAIT"
        return "CACHED"

    def done(self, now, d):
        state = d["state"]
        after = d["after"]
        if state == "STABLE":
            self.last = (after, d["ip"])
            if self.pool_net != after:
                self.pool_net = after
                self.pool_ips = {d["ip"]}
            else:
                self.pool_ips.add(d["ip"])
            self.changed_streak = 0
            self.due = now + 15
            direct_cn = d.get("route") == "direct" and d.get("geo") == "CN"
            self.ttl = now + (900 if d["policies"] != U or direct_cn else 120)
        elif state == "CHANGED":
            self.last = None
            if d.get("network") == after:
                ev = d.get("evidence", {})
                a_ip = ev.get("start", {}).get("ip", U)
                b_ip = ev.get("end", {}).get("ip", U)
                if U not in (a_ip, b_ip):
                    if self.pool_net != after:
                        self.pool_net = after
                        self.pool_ips = set()
                    self.pool_ips.update((a_ip, b_ip))
            self.changed_streak += 1
            self.due = now + min(600, 15 * (2 ** min(self.changed_streak, 5)))
            self.ttl = now + 120
        else:
            self.last = None
            self.changed_streak = 0
            self.due = now + 60
            self.ttl = now + 120
