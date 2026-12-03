"""Nmap 7.95 output and packet capture simulation engine."""

import datetime
import random
import re
import time

from .targets import (
    ATTACKER_IP,
    COMMON_PORTS_TCP,
    COMMON_PORTS_UDP,
    PORT_NAMES,
    TARGETS,
    resolve_host_token,
)


def parse_port_spec(spec):
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            if (bounds[0] and not bounds[0].isdigit()) or (bounds[1] and not bounds[1].isdigit()):
                return [], 'Your port specifications are illegal. Example of proper form: "-100,200-1024"'
            start = int(bounds[0]) if bounds[0] else 1
            end = int(bounds[1]) if bounds[1] else 65535
            if start < 1 or end > 65535 or start > end:
                return [], "Ports specified must be between 0 and 65535 inclusive"
            if end - start > 100:
                known = set(COMMON_PORTS_TCP + COMMON_PORTS_UDP)
                for t in TARGETS.values():
                    known.update(t["ports"].keys())
                ports.extend(sorted(p for p in known if start <= p <= end))
            else:
                ports.extend(range(start, end + 1))
        elif part.isdigit():
            p = int(part)
            if 1 <= p <= 65535:
                ports.append(p)
            else:
                return [], "Ports specified must be between 0 and 65535 inclusive"
        else:
            return [], f"Found no matches for the service mask '{part}' and your specified protocols"

    if not ports:
        return [], f"Your port specifications are illegal: '{spec}'"
    return sorted(set(ports)), None


def run_nmap_simulation(tokens):
    args = tokens[1:]
    if not args or "-h" in args or "--help" in args:
        help_txt = (
            "Nmap 7.95 ( https://nmap.org )\n"
            "Usage: nmap [Scan Type(s)] [Options] {target specification}\n"
            "SCAN TECHNIQUES:\n"
            "  -sS/sT/sA/sN/sF/sX: TCP SYN/Connect()/ACK/Null/FIN/Xmas scans\n"
            "  -sU: UDP Scan\n"
            "  -sn: Ping Scan - disable port scan\n"
            "HOST DISCOVERY:\n"
            "  -Pn: Treat all hosts as online -- skip host discovery\n"
            "PORT SPECIFICATION:\n"
            "  -p <port ranges>: Only scan specified ports\n"
            "  -p-: Scan all 65535 ports\n"
            "  -F: Fast mode - Scan fewer ports than the default scan\n"
            "SERVICE/VERSION & OS DETECTION:\n"
            "  -sV: Probe open ports to determine service/version info\n"
            "  -sC: equivalent to --script=default\n"
            "  -O: Enable OS detection\n"
            "  -A: Enable OS detection, version detection, script scanning\n"
            "OUTPUT:\n"
            "  -v: Increase verbosity level\n"
            "  --reason: Display the reason a port is in a particular state\n"
            "  --open: Only show open (or possibly open) ports"
        )
        return help_txt, []

    scan_type = "sS"
    flags = {
        "Pn": False, "sV": False, "sC": False, "O": False, "A": False,
        "sn": False, "reason": False, "open_only": False, "verbose": False,
        "fast": False, "all_ports": False, "timing": "T3",
    }
    custom_ports = None
    target_tokens = []

    i = 0
    while i < len(args):
        a = args[i]
        if a == "-p":
            if i + 1 >= len(args):
                return "nmap: option requires an argument -- 'p'\nSee the output of nmap -h for a summary of options.", []
            parsed_ports, err = parse_port_spec(args[i + 1])
            if err:
                return err + "\nQUITTING!", []
            custom_ports = parsed_ports
            i += 2
            continue
        elif a.startswith("-p") and len(a) > 2:
            if a == "-p-":
                flags["all_ports"] = True
            else:
                parsed_ports, err = parse_port_spec(a[2:])
                if err:
                    return err + "\nQUITTING!", []
                custom_ports = parsed_ports
        elif a == "--top-ports":
            if i + 1 < len(args):
                flags["fast"] = True
                i += 2
                continue
        elif a == "-Pn":
            flags["Pn"] = True
        elif a == "-sn":
            flags["sn"] = True
        elif a == "-sV":
            flags["sV"] = True
        elif a == "-sC":
            flags["sC"] = True
        elif a == "-O":
            flags["O"] = True
        elif a == "-A":
            flags["A"] = True
            flags["O"] = True
            flags["sV"] = True
            flags["sC"] = True
        elif a == "-F":
            flags["fast"] = True
        elif a == "--reason":
            flags["reason"] = True
        elif a == "--open":
            flags["open_only"] = True
        elif a in ("-v", "-vv"):
            flags["verbose"] = True
        elif re.match(r"^-T[0-5]$", a):
            flags["timing"] = a[1:]
        elif a in ("-sS", "-sT", "-sU", "-sA", "-sN", "-sF", "-sX"):
            scan_type = a[1:]
        elif a.startswith("-s") and len(a) > 3:
            rest = a[2:]
            for ch in ("T", "U", "A", "N", "F", "X", "S"):
                if ch in rest:
                    scan_type = "s" + ch
                    break
            if "V" in rest:
                flags["sV"] = True
            if "C" in rest:
                flags["sC"] = True
        elif a.startswith("-"):
            pass
        else:
            target_tokens.append(a)
        i += 1

    resolved_ips = []
    seen = set()
    is_subnet_scan = False
    for tok in target_tokens:
        if tok in ("192.168.1.0/24", "192.168.1.*"):
            is_subnet_scan = True
            for ip in sorted(TARGETS.keys()):
                if ip not in seen:
                    resolved_ips.append(ip)
                    seen.add(ip)
        else:
            resolved = resolve_host_token(tok) or tok
            if resolved not in seen:
                resolved_ips.append(resolved)
                seen.add(resolved)

    if not resolved_ips:
        return "WARNING: No targets were specified, so 0 hosts scanned.\nNmap done: 0 IP addresses (0 hosts up) scanned in 0.00 seconds", []

    now = datetime.datetime.now().astimezone()
    ts_str = now.strftime("%Y-%m-%d %H:%M %Z").strip()
    out_lines = [f"Starting Nmap 7.95 ( https://nmap.org ) at {ts_str}"]
    tcpdump = []
    base_time = time.time()
    pkt_idx = 0

    def add_pkt(src, dst, info):
        nonlocal pkt_idx
        pkt_idx += 1
        t = datetime.datetime.fromtimestamp(base_time + pkt_idx * 0.011)
        tcpdump.append(f"{t.strftime('%H:%M:%S.%f')} IP {src} > {dst}: {info}")

    hosts_up = 0
    for ip in resolved_ips:
        if ip not in TARGETS:
            out_lines.append(f'Failed to resolve "{ip}".')
            add_pkt(ATTACKER_IP, ip, "ICMP echo request, id 1337, seq 1, length 8")
            continue

        host = TARGETS[ip]
        if not flags["Pn"]:
            add_pkt(ATTACKER_IP, ip, "ICMP echo request, id 4210, seq 1, length 8")
            if host["icmp_allowed"]:
                add_pkt(ip, ATTACKER_IP, "ICMP echo reply, id 4210, seq 1, length 8")
            else:
                if not is_subnet_scan:
                    out_lines.append(
                        "Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn"
                    )
                continue

        hosts_up += 1
        out_lines.append(f"Nmap scan report for {host['hostname']} ({ip})")
        latency = round(random.uniform(0.0008, 0.0042), 4)
        reason_host = " (received user-set)" if flags["Pn"] else " (received echo-reply)"
        out_lines.append(f"Host is up{reason_host if flags['reason'] else ''} ({latency}s latency).")

        if flags["sn"]:
            out_lines.append(f"MAC Address: {host['mac']}")
            out_lines.append("")
            continue

        proto_target = "udp" if scan_type == "sU" else "tcp"
        if custom_ports is not None:
            scan_ports = custom_ports
            nominal_total = len(scan_ports)
        elif flags["fast"]:
            scan_ports = (
                COMMON_PORTS_UDP[:5]
                if proto_target == "udp"
                else [21, 22, 23, 53, 80, 139, 443, 445, 3306, 3389, 8080]
            )
            nominal_total = 100
        elif flags["all_ports"]:
            all_p = set(COMMON_PORTS_UDP if proto_target == "udp" else COMMON_PORTS_TCP)
            all_p.update(p for p, d in host["ports"].items() if d["proto"] == proto_target)
            scan_ports = sorted(all_p)
            nominal_total = 65535
        else:
            default_p = set(COMMON_PORTS_UDP if proto_target == "udp" else COMMON_PORTS_TCP)
            default_p.update(p for p, d in host["ports"].items() if d["proto"] == proto_target)
            scan_ports = sorted(default_p)
            nominal_total = 1000

        shown_rows = []
        closed_count = 0
        filtered_count = 0

        for port in scan_ports:
            src_port = random.randint(41000, 61000)
            pinfo = host["ports"].get(port)
            if pinfo and pinfo["proto"] == proto_target:
                actual_state = pinfo["state"]
                svc = pinfo["service"]
                ver = pinfo["version"]
                scripts = pinfo["scripts"]
            else:
                actual_state = host.get("default_closed_state", "closed")
                svc = PORT_NAMES.get(port, "unknown")
                ver = ""
                scripts = []

            reason = ""
            reported_state = actual_state

            if scan_type == "sS":
                add_pkt(f"{ATTACKER_IP}.{src_port}", f"{ip}.{port}", "Flags [S], seq 1000, win 1024, length 0")
                if actual_state == "open":
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port}", "Flags [S.], seq 5000, ack 1001, win 64240, length 0")
                    add_pkt(f"{ATTACKER_IP}.{src_port}", f"{ip}.{port}", "Flags [R], seq 1001, win 0, length 0")
                    reason = "syn-ack"
                elif actual_state == "closed":
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port}", "Flags [R.], seq 0, ack 1001, win 0, length 0")
                    reason = "reset"
                else:
                    reason = "no-response"

            elif scan_type == "sT":
                add_pkt(f"{ATTACKER_IP}.{src_port}", f"{ip}.{port}", "Flags [S], seq 2000, win 64240, length 0")
                if actual_state == "open":
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port}", "Flags [S.], seq 7000, ack 2001, win 64240, length 0")
                    add_pkt(f"{ATTACKER_IP}.{src_port}", f"{ip}.{port}", "Flags [.], ack 7001, win 502, length 0")
                    add_pkt(f"{ATTACKER_IP}.{src_port}", f"{ip}.{port}", "Flags [R.], seq 2001, ack 7001, win 502, length 0")
                    reason = "syn-ack"
                elif actual_state == "closed":
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port}", "Flags [R.], ack 2001, win 0, length 0")
                    reason = "conn-refused"
                else:
                    reason = "no-response"

            elif scan_type == "sA":
                add_pkt(f"{ATTACKER_IP}.{src_port}", f"{ip}.{port}", "Flags [.], ack 1, win 1024, length 0")
                if actual_state == "filtered":
                    reported_state = "filtered"
                    reason = "no-response"
                else:
                    reported_state = "unfiltered"
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port}", "Flags [R], seq 0, win 0, length 0")
                    reason = "reset"

            elif scan_type in ("sN", "sF", "sX"):
                flag_map = {"sN": "[none]", "sF": "[F]", "sX": "[FPU]"}
                add_pkt(f"{ATTACKER_IP}.{src_port}", f"{ip}.{port}", f"Flags {flag_map[scan_type]}, win 1024, length 0")
                if actual_state == "closed":
                    reported_state = "closed"
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port}", "Flags [R.], ack 1, win 0, length 0")
                    reason = "reset"
                else:
                    reported_state = "open|filtered"
                    reason = "no-response"

            elif scan_type == "sU":
                add_pkt(f"{ATTACKER_IP}.{src_port}", f"{ip}.{port}", "UDP, length 0")
                if actual_state == "open":
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port}", "UDP, length 24")
                    reason = "udp-response"
                elif actual_state == "closed":
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port}", "ICMP port unreachable, length 36")
                    reason = "port-unreach"
                else:
                    reported_state = "open|filtered"
                    reason = "no-response"

            if reported_state == "closed" and custom_ports is None:
                closed_count += 1
                continue
            if reported_state == "filtered" and custom_ports is None and host.get("default_closed_state") == "filtered" and port not in host["ports"]:
                filtered_count += 1
                continue
            if flags["open_only"] and "open" not in reported_state:
                continue

            if "open" in reported_state and (flags["sV"] or flags["sC"]):
                if proto_target == "udp":
                    add_pkt(f"{ATTACKER_IP}.{src_port+1}", f"{ip}.{port}", "UDP, length 32")
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port+1}", "UDP, length 68")
                else:
                    add_pkt(f"{ATTACKER_IP}.{src_port+1}", f"{ip}.{port}", "Flags [P.], seq 1:45, ack 1, win 502, length 44")
                    add_pkt(f"{ip}.{port}", f"{ATTACKER_IP}.{src_port+1}", "Flags [P.], seq 1:129, ack 45, win 502, length 128")

            shown_rows.append((f"{port}/{proto_target}", reported_state, reason, svc, ver, scripts))

        hidden_nominal = max(0, nominal_total - len(shown_rows))
        if closed_count > 0:
            shown_closed = hidden_nominal if custom_ports is None else closed_count
            out_lines.append(f"Not shown: {shown_closed} closed {proto_target} ports (reset)")
        if filtered_count > 0:
            shown_filt = hidden_nominal if custom_ports is None else filtered_count
            out_lines.append(f"Not shown: {shown_filt} filtered {proto_target} ports (no-response)")

        if shown_rows:
            if flags["reason"] and flags["sV"]:
                out_lines.append(f"{'PORT':<10} {'STATE':<14} {'SERVICE':<15} {'REASON':<14} VERSION")
            elif flags["reason"]:
                out_lines.append(f"{'PORT':<10} {'STATE':<14} {'SERVICE':<15} REASON")
            elif flags["sV"]:
                out_lines.append(f"{'PORT':<10} {'STATE':<14} {'SERVICE':<15} VERSION")
            else:
                out_lines.append(f"{'PORT':<10} {'STATE':<14} SERVICE")

            for p_col, st_col, rsn, svc, ver, scripts in shown_rows:
                v_str = ver if (flags["sV"] and "open" in st_col) else ""
                if flags["reason"] and flags["sV"]:
                    out_lines.append(f"{p_col:<10} {st_col:<14} {svc:<15} {rsn:<14} {v_str}".rstrip())
                elif flags["reason"]:
                    out_lines.append(f"{p_col:<10} {st_col:<14} {svc:<15} {rsn}".rstrip())
                elif flags["sV"]:
                    out_lines.append(f"{p_col:<10} {st_col:<14} {svc:<15} {v_str}".rstrip())
                else:
                    out_lines.append(f"{p_col:<10} {st_col:<14} {svc}".rstrip())

                if flags["sC"] and scripts and "open" in st_col:
                    for sc in scripts:
                        out_lines.append(sc)
        else:
            out_lines.append(f"All {nominal_total} scanned ports on {host['hostname']} ({ip}) are in ignored states.")

        out_lines.append(f"MAC Address: {host['mac']}")
        if flags["O"]:
            out_lines.append(f"OS details: {host['os']}")
            out_lines.append(f"OS CPE: {host['os_cpe']}")
        out_lines.append("")

    elapsed = round(random.uniform(0.35, 2.45), 2)
    plural_ip = "address" if len(resolved_ips) == 1 else "addresses"
    plural_up = "host" if hosts_up == 1 else "hosts"
    out_lines.append(
        f"Nmap done: {len(resolved_ips)} IP {plural_ip} ({hosts_up} {plural_up} up) scanned in {elapsed} seconds"
    )
    return "\n".join(out_lines), tcpdump
