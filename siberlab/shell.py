"""Pure CLI Kali Linux shell for SiberLab Practice Sandbox."""

import getpass
import os
import random
import shlex
import sys

try:
    import readline  # noqa: F401
except ImportError:
    readline = None

from .nmap_engine import run_nmap_simulation
from .services import (
    handle_curl,
    handle_ftp,
    handle_nc,
    handle_psql,
    handle_smbclient,
    handle_snmpwalk,
    handle_ssh,
    handle_telnet,
    run_posix_file_cmd,
)
from .targets import (
    ATTACKER_IP,
    TARGETS,
    build_local_fs_tree,
    resolve_host_token,
)
from .vfs import VirtualFS


class KaliShell:
    """Minimal CLI shell starting directly at root@kali:~#."""

    def __init__(self, input_fn=None, secret_fn=None, output_fn=None):
        self._input_fn = input_fn
        self._secret_fn = secret_fn
        self._output_fn = output_fn
        self.local_fs = VirtualFS(build_local_fs_tree(), home_dir="/root", default_owner="root")
        self.remote_fs_cache = {}
        self.ftp_fs_cache = {}
        self.smb_fs_cache = {}
        self.pg_db_cache = {}
        self.history = []
        self.last_packets = []
        self.running = True

    def write(self, text):
        if self._output_fn is not None:
            self._output_fn(text)
        else:
            sys.stdout.write(text)
            sys.stdout.flush()

    def read_line(self, prompt):
        if self._input_fn is not None:
            return self._input_fn(prompt)
        try:
            return input(prompt)
        except KeyboardInterrupt:
            self.write("^C\n")
            return ""
        except EOFError:
            self.write("\n")
            return None

    def read_secret(self, prompt):
        if self._secret_fn is not None:
            return self._secret_fn(prompt)
        if not sys.stdin.isatty():
            return self.read_line(prompt)
        try:
            return getpass.getpass(prompt)
        except KeyboardInterrupt:
            self.write("^C\n")
            return None
        except EOFError:
            self.write("\n")
            return None

    def clear_screen(self):
        if self._output_fn is None and sys.stdout.isatty():
            os.system("cls" if os.name == "nt" else "clear")

    def record_packets(self, packets):
        if packets:
            self.last_packets = list(packets)

    def _handle_ping(self, args):
        count = 4
        target_tok = None
        i = 0
        while i < len(args):
            if args[i] == "-c" and i + 1 < len(args) and args[i + 1].isdigit():
                count = max(1, min(10, int(args[i + 1])))
                i += 2
                continue
            elif args[i].startswith("-"):
                i += 1
                continue
            else:
                target_tok = args[i]
                i += 1

        if not target_tok:
            self.write("ping: usage error: Destination address required\n")
            return

        ip = resolve_host_token(target_tok) or target_tok
        self.write(f"PING {target_tok} ({ip}) 56(84) bytes of data.\n")
        pkts = []
        if ip in TARGETS and TARGETS[ip]["icmp_allowed"]:
            ttl = TARGETS[ip]["ttl"]
            for seq in range(1, count + 1):
                ms = round(random.uniform(0.35, 1.85), 2)
                self.write(f"64 bytes from {ip}: icmp_seq={seq} ttl={ttl} time={ms} ms\n")
                pkts.append(f"IP {ATTACKER_IP} > {ip}: ICMP echo request, id 4210, seq {seq}, length 64")
                pkts.append(f"IP {ip} > {ATTACKER_IP}: ICMP echo reply, id 4210, seq {seq}, length 64")
            self.write(f"\n--- {target_tok} ping statistics ---\n")
            self.write(f"{count} packets transmitted, {count} received, 0% packet loss\n")
        else:
            for seq in range(1, count + 1):
                pkts.append(f"IP {ATTACKER_IP} > {ip}: ICMP echo request, id 4210, seq {seq}, length 64")
            self.write(f"\n--- {target_tok} ping statistics ---\n")
            self.write(f"{count} packets transmitted, 0 received, 100% packet loss\n")
        self.record_packets(pkts)

    def _handle_tcpdump(self, args):
        self.write("tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\n")
        self.write("listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n")
        for line in self.last_packets[:80]:
            self.write(line + "\n")
        total = len(self.last_packets)
        if total > 80:
            self.write(f"... ({total - 80} more packets omitted)\n")
        self.write(f"\n{total} packets captured\n")
        self.write(f"{total} packets received by filter\n")
        self.write("0 packets dropped by kernel\n")

    def execute_command(self, line):
        line = line.strip()
        if not line:
            return

        self.history.append(line)
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            self.write(f"bash: syntax error: {exc}\n")
            return

        cmd = parts[0]
        args = parts[1:]

        if cmd in ("exit", "logout"):
            self.running = False
        elif cmd == "clear":
            self.clear_screen()
        elif cmd == "whoami":
            self.write("root\n")
        elif cmd == "id":
            self.write("uid=0(root) gid=0(root) groups=0(root)\n")
        elif cmd == "uname":
            self.write(("Linux kali 6.8.11-kali-amd64 #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux" if "-a" in args else "Linux") + "\n")
        elif cmd in ("ip", "ifconfig"):
            self.write(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n"
                "    link/ether 00:0c:29:aa:bb:cc brd ff:ff:ff:ff:ff:ff\n"
                f"    inet {ATTACKER_IP}/24 brd 192.168.1.255 scope global eth0\n"
            )
        elif cmd == "history":
            for idx, item in enumerate(self.history, 1):
                self.write(f"  {idx:>4}  {item}\n")
        elif run_posix_file_cmd(self, self.local_fs, cmd, args, owner="root"):
            pass
        elif cmd == "ping":
            self._handle_ping(args)
        elif cmd == "tcpdump":
            self._handle_tcpdump(args)
        elif cmd == "nmap":
            out_txt, pkts = run_nmap_simulation(parts)
            self.write(out_txt + "\n")
            self.record_packets(pkts)
        elif cmd == "ftp":
            handle_ftp(self, args)
        elif cmd == "ssh":
            handle_ssh(self, args)
        elif cmd == "telnet":
            handle_telnet(self, args)
        elif cmd == "curl":
            handle_curl(self, args)
        elif cmd == "smbclient":
            handle_smbclient(self, args)
        elif cmd == "psql":
            handle_psql(self, args)
        elif cmd == "snmpwalk":
            handle_snmpwalk(self, args)
        elif cmd == "nc":
            handle_nc(self, args)
        else:
            self.write(f"bash: {cmd}: command not found\n")

    def run(self):
        while self.running:
            prompt = f"root@kali:{self.local_fs.prompt_cwd()}# "
            line = self.read_line(prompt)
            if line is None:
                break
            self.execute_command(line)
