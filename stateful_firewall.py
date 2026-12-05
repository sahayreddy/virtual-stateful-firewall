"""
=============================================================
  Virtual Stateful Inspection Firewall
  Author : Network Security Engineer
  Description: Simulates a stateful TCP firewall engine.
               Runs across multiple packet-count batches:
               50, 100, 200, 300, 500 packets each.
=============================================================
"""

import csv
import os
import sys
import time
import random
from datetime import datetime

try:
    from scapy.all import rdpcap, IP, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# ─────────────────────────────────────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
INTERNAL_NETWORK      = "192.168."
STATE_TIMEOUT_SECONDS = 300
LOG_FILE              = "firewall_log.txt"
BATCH_SIZES           = [50, 100, 200, 300, 500]
RANDOM_SEED           = 42

# ─────────────────────────────────────────────────────────────────────────────
# CONNECTION STATES
# ─────────────────────────────────────────────────────────────────────────────
STATE_SYN_SENT     = "SYN_SENT"
STATE_SYN_RECEIVED = "SYN_RECEIVED"
STATE_ESTABLISHED  = "ESTABLISHED"
STATE_FIN_WAIT     = "FIN_WAIT"
STATE_CLOSED       = "CLOSED"

VERDICT_ALLOWED  = "ALLOWED"
VERDICT_DROPPED  = "DROPPED"
VERDICT_REJECTED = "REJECTED"

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"


# ─────────────────────────────────────────────────────────────────────────────
# STATE TABLE
# ─────────────────────────────────────────────────────────────────────────────
class StateTable:
    def __init__(self):
        self._table = {}

    @staticmethod
    def _key(src_ip, dst_ip, src_port, dst_port, proto):
        return (src_ip, dst_ip, int(src_port), int(dst_port), proto.upper())

    @staticmethod
    def _rev(key):
        a, b, c, d, e = key
        return (b, a, d, c, e)

    def _purge(self):
        now = time.time()
        stale = [k for k, v in self._table.items()
                 if now - v["last_seen"] > STATE_TIMEOUT_SECONDS]
        for k in stale:
            del self._table[k]

    def lookup(self, src_ip, dst_ip, sp, dp, proto):
        k = self._key(src_ip, dst_ip, sp, dp, proto)
        if k in self._table:
            return self._table[k], k
        r = self._rev(k)
        if r in self._table:
            return self._table[r], r
        return None, None

    def insert(self, src_ip, dst_ip, sp, dp, proto, state, direction):
        k = self._key(src_ip, dst_ip, sp, dp, proto)
        self._table[k] = {"state": state, "last_seen": time.time(),
                          "direction": direction, "pkt_count": 1}
        return k

    def update(self, key, new_state):
        if key in self._table:
            self._table[key]["state"]     = new_state
            self._table[key]["last_seen"] = time.time()
            self._table[key]["pkt_count"] += 1

    def remove(self, key):
        self._table.pop(key, None)

    def active_count(self):
        self._purge()
        return len(self._table)


# ─────────────────────────────────────────────────────────────────────────────
# FIREWALL ENGINE
# ─────────────────────────────────────────────────────────────────────────────
class StatefulFirewall:
    def __init__(self):
        self.state_table  = StateTable()
        self.stats        = {"total": 0, "allowed": 0, "dropped": 0, "rejected": 0}
        self._log_lines   = []
        self._log_records = []   # structured rows for Excel / PDF

    @staticmethod
    def _is_internal(ip):
        return ip.startswith(INTERNAL_NETWORK)

    def _direction(self, src_ip, dst_ip):
        if self._is_internal(src_ip) and not self._is_internal(dst_ip):
            return "outbound"
        if not self._is_internal(src_ip) and self._is_internal(dst_ip):
            return "inbound"
        return "outbound"

    @staticmethod
    def _parse_flags(raw):
        if isinstance(raw, (set, frozenset)):
            return set(raw)
        if isinstance(raw, int):
            r = set()
            if raw & 0x02: r.add("S")
            if raw & 0x10: r.add("A")
            if raw & 0x01: r.add("F")
            if raw & 0x04: r.add("R")
            if raw & 0x08: r.add("P")
            return r
        m = {"S","A","F","R","P","U"}
        return {c for c in str(raw).upper() if c in m}

    def process_packet(self, src_ip, dst_ip, sp, dp, proto, flags_raw,
                       pkt_id=None, desc=""):
        self.stats["total"] += 1
        proto = proto.upper()
        flags = self._parse_flags(flags_raw) if proto == "TCP" else set()
        direction = self._direction(src_ip, dst_ip)
        entry, key = self.state_table.lookup(src_ip, dst_ip, sp, dp, proto)

        if proto == "TCP":
            verdict, reason = self._tcp(src_ip, dst_ip, sp, dp, flags, direction, entry, key)
        elif proto == "UDP":
            verdict, reason = self._udp(src_ip, dst_ip, sp, dp, direction, entry, key)
        else:
            verdict, reason = self._other(direction, entry)

        self.stats[verdict.lower()] += 1
        self._log(pkt_id, src_ip, sp, dst_ip, dp, proto, flags_raw,
                  direction, verdict, reason, desc)
        return verdict, reason

    def _tcp(self, src_ip, dst_ip, sp, dp, flags, direction, entry, key):
        if "R" in flags and entry:
            self.state_table.remove(key)
            return VERDICT_ALLOWED, "RST - connection torn down"
        if "S" in flags and "A" not in flags:
            if direction == "outbound":
                self.state_table.insert(src_ip, dst_ip, sp, dp, "TCP",
                                        STATE_SYN_SENT, direction)
                return VERDICT_ALLOWED, "Outbound SYN - state created (SYN_SENT)"
            return VERDICT_DROPPED, "Unsolicited inbound SYN - no matching state"
        if "S" in flags and "A" in flags:
            if entry and entry["state"] == STATE_SYN_SENT:
                self.state_table.update(key, STATE_SYN_RECEIVED)
                return VERDICT_ALLOWED, "SYN-ACK - state -> SYN_RECEIVED"
            return VERDICT_DROPPED, "SYN-ACK without prior SYN - dropped"
        if "A" in flags and "S" not in flags:
            if entry:
                cur = entry["state"]
                if cur == STATE_SYN_RECEIVED:
                    self.state_table.update(key, STATE_ESTABLISHED)
                    return VERDICT_ALLOWED, "Final ACK - connection ESTABLISHED"
                elif cur in (STATE_ESTABLISHED, STATE_FIN_WAIT, STATE_CLOSED):
                    self.state_table.update(key, STATE_ESTABLISHED if cur != STATE_FIN_WAIT else STATE_CLOSED)
                    return VERDICT_ALLOWED, f"ACK in {cur} - packet accepted"
                else:
                    self.state_table.update(key, cur)
                    return VERDICT_ALLOWED, f"ACK in state {cur}"
            return VERDICT_REJECTED, "ACK with no state - REJECTED (ACK scan)"
        if "F" in flags:
            if entry and entry["state"] == STATE_ESTABLISHED:
                self.state_table.update(key, STATE_FIN_WAIT)
                return VERDICT_ALLOWED, "FIN - state -> FIN_WAIT"
            elif entry:
                self.state_table.remove(key)
                return VERDICT_ALLOWED, "FIN - connection closed"
            return VERDICT_DROPPED, "FIN with no state - dropped"
        if entry and entry["state"] == STATE_ESTABLISHED:
            self.state_table.update(key, STATE_ESTABLISHED)
            return VERDICT_ALLOWED, "Data packet - ESTABLISHED session"
        if direction == "outbound":
            self.state_table.insert(src_ip, dst_ip, sp, dp, "TCP",
                                    STATE_ESTABLISHED, direction)
            return VERDICT_ALLOWED, "Outbound TCP - state created"
        return VERDICT_DROPPED, "No state for inbound packet - dropped"

    def _udp(self, src_ip, dst_ip, sp, dp, direction, entry, key):
        if direction == "outbound":
            if not entry:
                self.state_table.insert(src_ip, dst_ip, sp, dp, "UDP",
                                        STATE_ESTABLISHED, direction)
                return VERDICT_ALLOWED, "Outbound UDP - state created"
            self.state_table.update(key, STATE_ESTABLISHED)
            return VERDICT_ALLOWED, "Outbound UDP - state updated"
        if entry:
            self.state_table.update(key, STATE_ESTABLISHED)
            return VERDICT_ALLOWED, "Inbound UDP - matches existing state"
        return VERDICT_DROPPED, "Unsolicited inbound UDP - dropped"

    def _other(self, direction, entry):
        if direction == "outbound":
            return VERDICT_ALLOWED, "Outbound non-TCP/UDP - allowed"
        if entry:
            return VERDICT_ALLOWED, "Inbound - matches state"
        return VERDICT_DROPPED, "Unsolicited inbound - dropped"

    def _log(self, pkt_id, src_ip, sp, dst_ip, dp, proto,
             flags, direction, verdict, reason, desc):
        ts   = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        line = (f"[{ts}] PKT#{pkt_id or '?':>5} | {proto:<4} | "
                f"{src_ip}:{sp} -> {dst_ip}:{dp} | "
                f"FLAGS={str(flags):<8} | DIR={direction:<8} | "
                f"{verdict:<8} | {reason}")
        self._log_lines.append(line)
        self._log_records.append({
            "Packet#":     pkt_id,
            "Time":        ts,
            "Protocol":    proto,
            "Source IP":   src_ip,
            "Src Port":    sp,
            "Dest IP":     dst_ip,
            "Dst Port":    dp,
            "Flags":       str(flags),
            "Direction":   direction,
            "Verdict":     verdict,
            "Reason":      reason,
            "Description": desc,
        })
        colour = (GREEN if verdict == VERDICT_ALLOWED else
                  RED   if verdict == VERDICT_REJECTED else YELLOW)
        print(f"{colour}{line}{RESET}")

    def summary(self, label=""):
        active = self.state_table.active_count()
        blocked = self.stats["dropped"] + self.stats["rejected"]
        tag = f" [{label}]" if label else ""
        sep = "-" * 62
        print(f"\n{BOLD}{CYAN}{sep}")
        print(f"  FIREWALL SUMMARY{tag}")
        print(sep + RESET)
        print(f"  {'Total packets processed':<35} {self.stats['total']:>6}")
        print(f"  {GREEN}{'Packets ALLOWED':<35}{RESET} {self.stats['allowed']:>6}")
        print(f"  {YELLOW}{'Packets DROPPED':<35}{RESET} {self.stats['dropped']:>6}")
        print(f"  {RED}{'Packets REJECTED':<35}{RESET} {self.stats['rejected']:>6}")
        print(f"  {'Total BLOCKED':<35} {blocked:>6}")
        print(f"  {'Active states in table':<35} {active:>6}")
        print(f"{BOLD}{CYAN}{sep}{RESET}\n")
        return {
            "batch":     label,
            "total":     self.stats["total"],
            "allowed":   self.stats["allowed"],
            "dropped":   self.stats["dropped"],
            "rejected":  self.stats["rejected"],
            "blocked":   blocked,
            "active":    active,
            "records":   list(self._log_records),
            "log_lines": list(self._log_lines),
        }


# ─────────────────────────────────────────────────────────────────────────────
# PACKET GENERATOR
# ─────────────────────────────────────────────────────────────────────────────
INTERNAL_HOSTS = [f"192.168.1.{i}" for i in range(10, 30)]
EXTERNAL_HOSTS = ["93.184.216.34","8.8.8.8","8.8.4.4","104.18.22.50",
                  "151.101.1.140","142.250.80.46","13.107.42.14","52.84.12.99"]
ATTACKER_HOSTS = ["185.220.101.5","45.33.32.156","198.20.69.74",
                  "1.2.3.4","222.186.30.112","103.99.0.122"]
WEB_PORTS   = [80, 443, 8080, 8443]
OTHER_PORTS = [21, 25, 22, 110, 143, 3389, 3306, 5432]


def generate_packets(n: int) -> list:
    """Generate exactly n realistic mixed-traffic packets (fixed seed = reproducible)."""
    rng = random.Random(RANDOM_SEED)
    packets = []
    sid = 0

    while len(packets) < n:
        rem  = n - len(packets)
        roll = rng.random()

        if roll < 0.45:                           # outbound TCP session
            src = rng.choice(INTERNAL_HOSTS); dst = rng.choice(EXTERNAL_HOSTS)
            sp  = rng.randint(49152, 65535);  dp  = rng.choice(WEB_PORTS)
            svc = "HTTP" if dp in (80, 8080) else "HTTPS"
            dc  = rng.randint(1, min(4, max(1, rem - 4)))
            batch = [
                (src, dst, sp, dp, "TCP", "S",  f"S{sid} {svc} SYN"),
                (dst, src, dp, sp, "TCP", "SA", f"S{sid} {svc} SYN-ACK"),
                (src, dst, sp, dp, "TCP", "A",  f"S{sid} {svc} ACK"),
            ]
            for d in range(dc):
                if d % 2 == 0:
                    batch.append((src, dst, sp, dp, "TCP", "PA", f"S{sid} {svc} req#{d+1}"))
                else:
                    batch.append((dst, src, dp, sp, "TCP", "PA", f"S{sid} {svc} resp#{d+1}"))
            batch += [(src, dst, sp, dp, "TCP", "FA", f"S{sid} {svc} FIN"),
                      (dst, src, dp, sp, "TCP", "A",  f"S{sid} {svc} ACK-FIN")]
            for p in batch:
                if len(packets) < n: packets.append(p)

        elif roll < 0.60:                         # UDP DNS
            if rem < 2: continue
            src = rng.choice(INTERNAL_HOSTS); dst = rng.choice(["8.8.8.8","8.8.4.4"])
            sp  = rng.randint(49152, 65535)
            packets.append((src, dst, sp, 53, "UDP", 0, f"S{sid} DNS query"))
            if len(packets) < n:
                packets.append((dst, src, 53, sp, "UDP", 0, f"S{sid} DNS reply"))

        elif roll < 0.70:                         # ICMP ping
            src = rng.choice(INTERNAL_HOSTS); dst = rng.choice(EXTERNAL_HOSTS)
            packets.append((src, dst, 0, 0, "ICMP", 0, f"S{sid} ICMP request"))
            if len(packets) < n:
                packets.append((dst, src, 0, 0, "ICMP", 0, f"S{sid} ICMP reply"))

        elif roll < 0.85:                         # port scan
            atk  = rng.choice(ATTACKER_HOSTS); vic = rng.choice(INTERNAL_HOSTS)
            port = rng.choice(WEB_PORTS + OTHER_PORTS)
            packets.append((atk, vic, rng.randint(1024,65535), port,
                            "TCP", "S", f"S{sid} PORT-SCAN port {port}"))

        elif roll < 0.95:                         # ACK scan
            atk  = rng.choice(ATTACKER_HOSTS); vic = rng.choice(INTERNAL_HOSTS)
            port = rng.choice(WEB_PORTS + OTHER_PORTS)
            packets.append((atk, vic, rng.randint(1024,65535), port,
                            "TCP", "A", f"S{sid} ACK-SCAN port {port}"))

        else:                                     # UDP flood
            atk = rng.choice(ATTACKER_HOSTS); vic = rng.choice(INTERNAL_HOSTS)
            packets.append((atk, vic, rng.randint(1024,65535),
                            rng.choice([53,123,161,500]),
                            "UDP", 0, f"S{sid} UDP-FLOOD"))
        sid += 1

    return packets[:n]


# ─────────────────────────────────────────────────────────────────────────────
# MULTI-BATCH RUNNER
# ─────────────────────────────────────────────────────────────────────────────
def run_all_batches() -> list:
    all_results = []
    for count in BATCH_SIZES:
        label = f"{count} packets"
        print(f"\n{BOLD}{CYAN}{'='*68}")
        print(f"   BATCH: {label.upper()}")
        print(f"{'='*68}{RESET}")
        fw = StatefulFirewall()
        for i, (src, dst, sp, dp, proto, flags, desc) in enumerate(generate_packets(count), 1):
            print(f"\n  {BOLD}[Pkt {i:>3}/{count}] {desc}{RESET}")
            fw.process_packet(src, dst, sp, dp, proto, flags, i, desc)
        all_results.append(fw.summary(label=label))
    return all_results


def print_comparative_summary(results: list):
    sep = "=" * 76
    print(f"\n{BOLD}{CYAN}{sep}")
    print("   COMPARATIVE SUMMARY - ALL BATCHES")
    print(sep + RESET)
    print(f"  {BOLD}{'Batch':<14} {'Total':>6} {'Allowed':>8} "
          f"{'Dropped':>8} {'Rejected':>9} {'Blocked':>8} {'States':>7} {'Block%':>7}{RESET}")
    print("  " + "-" * 72)
    for r in results:
        pct = r["blocked"] / r["total"] * 100 if r["total"] else 0
        print(f"  {r['batch']:<14} {r['total']:>6} "
              f"{GREEN}{r['allowed']:>8}{RESET} "
              f"{YELLOW}{r['dropped']:>8}{RESET} "
              f"{RED}{r['rejected']:>9}{RESET} "
              f"{r['blocked']:>8} {r['active']:>7} {pct:>6.1f}%")
    print(f"{BOLD}{CYAN}{sep}{RESET}\n")


def write_log_file(results: list):
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write("VIRTUAL STATEFUL INSPECTION FIREWALL - FULL PACKET LOG\n")
        f.write("=" * 70 + "\n")
        f.write(f"Generated : {datetime.now()}\n\n")
        for r in results:
            f.write(f"\n{'='*70}\n BATCH: {r['batch']}\n{'='*70}\n")
            f.write("\n".join(r["log_lines"]))
            f.write(f"\n\nSUMMARY: Total={r['total']} Allowed={r['allowed']} "
                    f"Dropped={r['dropped']} Rejected={r['rejected']} "
                    f"Blocked={r['blocked']} States={r['active']}\n")
    print(f"[+] Full log written -> {LOG_FILE}")


# ─────────────────────────────────────────────────────────────────────────────
# CSV / PCAP SINGLE-FILE MODES (kept for compatibility)
# ─────────────────────────────────────────────────────────────────────────────
def run_from_csv(firewall, filepath):
    print(f"\n{BOLD}[+] Reading CSV: {filepath}{RESET}")
    FIELD_MAP = {
        "source ip":"src_ip","srcip":"src_ip","src_ip":"src_ip","src ip":"src_ip",
        "destination ip":"dst_ip","dstip":"dst_ip","dst_ip":"dst_ip","dst ip":"dst_ip",
        "source port":"src_port","sport":"src_port","src_port":"src_port","src port":"src_port",
        "destination port":"dst_port","dport":"dst_port","dst_port":"dst_port","dst port":"dst_port",
        "protocol":"proto","proto":"proto","flags":"flags","tcp flags":"flags",
    }
    def norm(n): return FIELD_MAP.get(n.strip().lower(), n.strip().lower())
    n = 0
    with open(filepath, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames: print("[!] No header."); return
        rn = {orig: norm(orig) for orig in reader.fieldnames}
        for row in reader:
            row = {rn[k]: v for k, v in row.items()}
            n += 1
            proto = row.get("proto","TCP").strip().upper()
            proto = {"6":"TCP","17":"UDP","1":"ICMP"}.get(proto, proto)
            firewall.process_packet(
                row.get("src_ip","192.168.1.1"), row.get("dst_ip","8.8.8.8"),
                int(row.get("src_port",0) or 0), int(row.get("dst_port",0) or 0),
                proto, row.get("flags", 0), n)
    print(f"[+] {n} records read.")


def run_from_pcap(firewall, filepath):
    if not SCAPY_AVAILABLE:
        print("[!] Scapy not installed. pip install scapy"); sys.exit(1)
    packets = rdpcap(filepath)
    for i, pkt in enumerate(packets, 1):
        if not pkt.haslayer(IP): continue
        ip = pkt[IP]; proto = "OTHER"; sp = dp = 0; flags = 0
        if pkt.haslayer(TCP):
            proto = "TCP"; sp = pkt[TCP].sport; dp = pkt[TCP].dport; flags = int(pkt[TCP].flags)
        elif pkt.haslayer(UDP):
            proto = "UDP"; sp = pkt[UDP].sport; dp = pkt[UDP].dport
        elif pkt.haslayer(ICMP):
            proto = "ICMP"
        firewall.process_packet(ip.src, ip.dst, sp, dp, proto, flags, i)


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    print(f"\n{BOLD}{CYAN}{'='*68}")
    print("   VIRTUAL STATEFUL INSPECTION FIREWALL")
    print(f"   Internal network : {INTERNAL_NETWORK}*")
    print(f"   Batch sizes      : {BATCH_SIZES}")
    print(f"{'='*68}{RESET}")

    if len(sys.argv) > 1:
        filepath = sys.argv[1]
        if not os.path.isfile(filepath):
            print(f"[!] File not found: {filepath}"); sys.exit(1)
        fw = StatefulFirewall()
        ext = os.path.splitext(filepath)[1].lower()
        if ext in (".pcap", ".pcapng"):
            run_from_pcap(fw, filepath)
        elif ext in (".csv", ".tsv", ".txt"):
            run_from_csv(fw, filepath)
        else:
            print("[!] Unsupported file type."); sys.exit(1)
        result = fw.summary()
        write_log_file([result])
    else:
        results = run_all_batches()
        print_comparative_summary(results)
        write_log_file(results)


if __name__ == "__main__":
    main()
