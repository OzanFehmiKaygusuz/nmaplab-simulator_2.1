"""Interactive and single-shot network service clients for SiberLab Practice Sandbox."""

import copy
import datetime
import posixpath
import random
import re
import shlex
from urllib.parse import urlparse

from .targets import (
    ATTACKER_IP,
    TARGETS,
    clone_host_fs,
    get_port_state,
    resolve_host_token,
)
from .vfs import VirtualFS


def _ts():
    return datetime.datetime.now().strftime("%H:%M:%S.%f")


def _pkt_tcp_connect(ip, port, state):
    sp = random.randint(42000, 61000)
    pkts = [f"{_ts()} IP {ATTACKER_IP}.{sp} > {ip}.{port}: Flags [S], seq 1000, win 64240, length 0"]
    if state == "open":
        pkts.append(f"{_ts()} IP {ip}.{port} > {ATTACKER_IP}.{sp}: Flags [S.], seq 5000, ack 1001, win 64240, length 0")
        pkts.append(f"{_ts()} IP {ATTACKER_IP}.{sp} > {ip}.{port}: Flags [.], ack 5001, win 502, length 0")
    elif state == "closed":
        pkts.append(f"{_ts()} IP {ip}.{port} > {ATTACKER_IP}.{sp}: Flags [R.], seq 0, ack 1001, win 0, length 0")
    return pkts


def run_posix_file_cmd(shell, vfs, cmd, args, owner):
    """Shared POSIX utility commands for local and remote shells. Returns True if handled."""
    if cmd == "pwd":
        shell.write(vfs.cwd + "\n")
        return True
    if cmd == "cd":
        target_dir = args[0] if args else "~"
        err = vfs.chdir(target_dir)
        if err:
            shell.write(err + "\n")
        return True
    if cmd == "ls":
        show_all = False
        long_fmt = False
        path_arg = None
        for a in args:
            if a.startswith("-") and len(a) > 1:
                if "a" in a:
                    show_all = True
                if "l" in a:
                    long_fmt = True
            else:
                path_arg = a
        out, err = vfs.list_dir(path_arg, show_all=show_all, long_fmt=long_fmt, owner=owner)
        if err:
            shell.write(err + "\n")
        elif out:
            shell.write(out + "\n")
        return True
    if cmd == "cat":
        for p in args:
            content, err = vfs.read_file(p)
            if err:
                shell.write(err + "\n")
            else:
                shell.write(content)
                if content and not content.endswith("\n"):
                    shell.write("\n")
        return True
    if cmd == "head" or cmd == "tail":
        n = 10
        files = []
        i = 0
        while i < len(args):
            if args[i] == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
                n = int(args[i + 1])
                i += 2
            elif args[i].startswith("-n") and args[i][2:].isdigit():
                n = int(args[i][2:])
                i += 1
            elif args[i].startswith("-"):
                i += 1
            else:
                files.append(args[i])
                i += 1
        for p in files:
            content, err = vfs.read_file(p)
            if err:
                shell.write(err.replace("cat:", f"{cmd}:") + "\n")
            else:
                lines = content.splitlines(True)
                sel = lines[:n] if cmd == "head" else lines[-n:]
                shell.write("".join(sel))
                if sel and not sel[-1].endswith("\n"):
                    shell.write("\n")
        return True
    if cmd == "grep":
        ignore_case = False
        pos = []
        for a in args:
            if a == "-i":
                ignore_case = True
            elif a.startswith("-"):
                pass
            else:
                pos.append(a)
        if len(pos) < 2:
            shell.write("Usage: grep [-i] PATTERN FILE...\n")
            return True
        pat = pos[0]
        flags = re.IGNORECASE if ignore_case else 0
        for p in pos[1:]:
            content, err = vfs.read_file(p)
            if err:
                shell.write(err.replace("cat:", "grep:") + "\n")
            else:
                for ln in content.splitlines():
                    if re.search(pat, ln, flags):
                        prefix = f"{p}:" if len(pos) > 2 else ""
                        shell.write(prefix + ln + "\n")
        return True
    if cmd == "mkdir":
        if not args:
            shell.write("mkdir: missing operand\n")
            return True
        for p in args:
            if p.startswith("-"):
                continue
            err = vfs.make_dir(p)
            if err:
                shell.write(err + "\n")
        return True
    if cmd == "touch":
        if not args:
            shell.write("touch: missing file operand\n")
            return True
        for p in args:
            if not vfs.exists(p):
                err = vfs.write_file(p, "")
                if err:
                    shell.write(f"touch: {err}\n")
        return True
    if cmd == "rm":
        recursive = False
        targets = []
        for a in args:
            if a.startswith("-") and len(a) > 1:
                if "r" in a or "R" in a:
                    recursive = True
            else:
                targets.append(a)
        if not targets:
            shell.write("rm: missing operand\n")
            return True
        for p in targets:
            err = vfs.remove(p, recursive=recursive)
            if err:
                shell.write(err + "\n")
        return True
    if cmd == "echo":
        if ">" in args:
            idx = args.index(">")
            text = " ".join(args[:idx]) + "\n"
            if idx + 1 < len(args):
                err = vfs.write_file(args[idx + 1], text)
                if err:
                    shell.write(f"bash: {err}\n")
            else:
                shell.write("bash: syntax error near unexpected token 'newline'\n")
        else:
            shell.write(" ".join(args) + "\n")
        return True
    return False


# ==============================================================================
# REMOTE POSIX SHELL (Shared by SSH & Telnet)
# ==============================================================================
def _run_remote_shell(shell, ip, username, user_meta, is_telnet=False):
    host = TARGETS[ip]
    short_host = host["short_host"]
    if ip not in shell.remote_fs_cache:
        shell.remote_fs_cache[ip] = clone_host_fs(ip)
    remote_fs = VirtualFS(
        shell.remote_fs_cache[ip],
        home_dir=user_meta["home"],
        default_owner=username,
    )

    while True:
        prompt = f"{username}@{short_host}:{remote_fs.prompt_cwd()}$ "
        line = shell.read_line(prompt)
        if line is None:
            shell.write("logout\n")
            break
        line = line.strip()
        if not line:
            continue

        try:
            parts = shlex.split(line)
        except ValueError as exc:
            shell.write(f"bash: syntax error: {exc}\n")
            continue

        cmd = parts[0]
        args = parts[1:]

        if cmd in ("exit", "logout"):
            break
        elif cmd == "clear":
            shell.clear_screen()
        elif cmd == "whoami":
            shell.write(username + "\n")
        elif cmd == "id":
            shell.write(f"uid={user_meta['uid']}({username}) gid={user_meta['gid']}({username}) groups={user_meta['groups']}\n")
        elif cmd == "uname":
            shell.write((host["uname"] if "-a" in args else "Linux") + "\n")
        elif cmd == "ps":
            shell.write("USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
            for proc in host.get("processes", []):
                shell.write(proc + "\n")
        elif cmd in ("ss", "netstat"):
            for ln in host.get("listeners", []):
                shell.write(ln + "\n")
        elif run_posix_file_cmd(shell, remote_fs, cmd, args, owner=username):
            pass
        else:
            shell.write(f"bash: {cmd}: command not found\n")

    if is_telnet:
        shell.write("Connection closed by foreign host.\n")
    else:
        shell.write(f"Connection to {ip} closed.\n")


# ==============================================================================
# 1. FTP CLIENT (get, put, mkdir, delete, ls, cd, pwd)
# ==============================================================================
def handle_ftp(shell, args):
    if not args:
        shell.write("usage: ftp host-name [port]\n")
        return

    raw_host = args[0]
    port = 21
    if len(args) > 1:
        if not args[1].isdigit():
            shell.write(f"ftp: {args[1]}: bad port number\n")
            return
        port = int(args[1])

    ip = resolve_host_token(raw_host) or raw_host
    state, _ = get_port_state(ip, port, "tcp")
    shell.record_packets(_pkt_tcp_connect(ip, port, state))

    if state == "closed":
        shell.write("ftp: connect: Connection refused\n")
        return
    if state != "open":
        shell.write("ftp: connect: Connection timed out\n")
        return

    host = TARGETS[ip]
    ftp_cfg = host.get("ftp")
    if not ftp_cfg or ftp_cfg.get("port") != port:
        shell.write(f"Connected to {ip}.\n421 Service not available, remote server has closed connection\n")
        return

    shell.write(f"Connected to {ip}.\n")
    shell.write(ftp_cfg["banner"] + "\n")

    user = shell.read_line(f"Name ({ip}:root): ")
    if user is None:
        return
    user = user.strip() or "root"

    shell.write("331 Please specify the password.\n")
    password = shell.read_secret("Password:")
    if password is None:
        return

    authed = False
    if ftp_cfg.get("allow_anonymous") and user.lower() in ("anonymous", "ftp"):
        authed = True
    elif user in ftp_cfg.get("users", {}) and ftp_cfg["users"][user] == password:
        authed = True

    if not authed:
        shell.write("530 Login incorrect.\nLogin failed.\n")
        return

    shell.write("230 Login successful.\n")
    shell.write("Remote system type is UNIX.\n")
    shell.write("Using binary mode to transfer files.\n")

    if ip not in shell.ftp_fs_cache:
        shell.ftp_fs_cache[ip] = copy.deepcopy(ftp_cfg["fs"])
    ftp_fs = VirtualFS(shell.ftp_fs_cache[ip], home_dir="/", default_owner="ftp")

    while True:
        line = shell.read_line("ftp> ")
        if line is None:
            shell.write("221 Goodbye.\n")
            break
        line = line.strip()
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            shell.write("?Invalid command\n")
            continue

        cmd = parts[0].lower()
        cargs = parts[1:]

        if cmd in ("exit", "quit", "bye"):
            shell.write("221 Goodbye.\n")
            break
        elif cmd == "pwd":
            shell.write(f'257 "{ftp_fs.cwd}" is the current directory\n')
        elif cmd in ("ls", "dir"):
            path_arg = cargs[0] if cargs else None
            out, err = ftp_fs.list_dir(path_arg, show_all=False, long_fmt=True, owner="ftp")
            shell.write("200 PORT command successful. Consider using PASV.\n")
            shell.write("150 Here comes the directory listing.\n")
            if not err and out:
                lines = out.splitlines()
                if lines and lines[0].startswith("total "):
                    lines = lines[1:]
                if lines:
                    shell.write("\n".join(lines) + "\n")
            shell.write("226 Directory send OK.\n")
        elif cmd == "cd":
            if not cargs:
                shell.write("usage: cd remote-directory\n")
                continue
            if ftp_fs.chdir(cargs[0]):
                shell.write("550 Failed to change directory.\n")
            else:
                shell.write("250 Directory successfully changed.\n")
        elif cmd == "mkdir":
            if not cargs:
                shell.write("usage: mkdir directory-name\n")
                continue
            if ftp_fs.make_dir(cargs[0]):
                shell.write("550 Create directory operation failed.\n")
            else:
                shell.write(f'257 "{ftp_fs.resolve(cargs[0])}" created\n')
        elif cmd in ("delete", "del"):
            if not cargs:
                shell.write("usage: delete remote-file\n")
                continue
            if ftp_fs.remove(cargs[0], recursive=False):
                shell.write("550 Delete operation failed.\n")
            else:
                shell.write("250 Delete operation successful.\n")
        elif cmd == "get":
            if not cargs:
                shell.write("usage: get remote-file [local-file]\n")
                continue
            remote_file = cargs[0]
            local_name = cargs[1] if len(cargs) > 1 else posixpath.basename(remote_file)
            content, err = ftp_fs.read_file(remote_file)
            shell.write(f"local: {local_name} remote: {remote_file}\n")
            shell.write("200 PORT command successful. Consider using PASV.\n")
            if err:
                shell.write("550 Failed to open file.\n")
            else:
                size = len(content.encode("utf-8"))
                werr = shell.local_fs.write_file(local_name, content)
                if werr:
                    shell.write(f"local: {local_name}: {werr}\n")
                else:
                    shell.write(f"150 Opening BINARY mode data connection for {remote_file} ({size} bytes).\n")
                    shell.write("226 Transfer complete.\n")
                    shell.write(f"{size} bytes received in 0.00 secs (120.4 kB/s)\n")
        elif cmd == "put":
            if not cargs:
                shell.write("usage: put local-file [remote-file]\n")
                continue
            local_file = cargs[0]
            remote_name = cargs[1] if len(cargs) > 1 else posixpath.basename(local_file)
            content, err = shell.local_fs.read_file(local_file)
            if err:
                shell.write(f"local: {local_file}: No such file or directory\n")
                continue
            shell.write(f"local: {local_file} remote: {remote_name}\n")
            shell.write("200 PORT command successful. Consider using PASV.\n")
            werr = ftp_fs.write_file(remote_name, content)
            if werr:
                shell.write("553 Could not create file.\n")
            else:
                size = len(content.encode("utf-8"))
                shell.write(f"150 Ok to send data.\n")
                shell.write("226 Transfer complete.\n")
                shell.write(f"{size} bytes sent in 0.00 secs (98.2 kB/s)\n")
        elif cmd == "help":
            shell.write("cd  delete  dir  exit  get  ls  mkdir  put  pwd  quit\n")
        else:
            shell.write("?Invalid command\n")


# ==============================================================================
# 2. SSH CLIENT
# ==============================================================================
def handle_ssh(shell, args):
    port = 22
    target_spec = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-p":
            if i + 1 >= len(args) or not args[i + 1].isdigit():
                shell.write("Bad port ''\n")
                return
            port = int(args[i + 1])
            i += 2
            continue
        elif a.startswith("-p") and a[2:].isdigit():
            port = int(a[2:])
        elif a.startswith("-"):
            pass
        else:
            target_spec = a
        i += 1

    if not target_spec:
        shell.write("usage: ssh [-p port] [user@]hostname\n")
        return

    if "@" in target_spec:
        username, raw_host = target_spec.split("@", 1)
    else:
        username, raw_host = "root", target_spec

    ip = resolve_host_token(raw_host) or raw_host
    state, pinfo = get_port_state(ip, port, "tcp")
    shell.record_packets(_pkt_tcp_connect(ip, port, state))

    if state == "closed":
        shell.write(f"ssh: connect to host {ip} port {port}: Connection refused\n")
        return
    if state != "open":
        shell.write(f"ssh: connect to host {ip} port {port}: Connection timed out\n")
        return

    host = TARGETS[ip]
    ssh_cfg = host.get("ssh")
    if not ssh_cfg or ssh_cfg.get("port") != port or (pinfo and pinfo["service"] != "ssh"):
        shell.write("kex_exchange_identification: Connection closed by remote host\n")
        return

    users = ssh_cfg.get("users", {})
    for attempt in range(3):
        pw = shell.read_secret(f"{username}@{ip}'s password: ")
        if pw is None:
            return
        if username in users and users[username]["password"] == pw:
            _run_remote_shell(shell, ip, username, users[username], is_telnet=False)
            return
        if attempt < 2:
            shell.write("Permission denied, please try again.\n")
        else:
            shell.write(f"{username}@{ip}: Permission denied (publickey,password).\n")


# ==============================================================================
# 3. TELNET CLIENT
# ==============================================================================
def handle_telnet(shell, args):
    if not args:
        shell.write("usage: telnet host [port]\n")
        return

    raw_host = args[0]
    port = 23
    if len(args) > 1:
        if not args[1].isdigit():
            shell.write(f"telnet: {args[1]}: bad port\n")
            return
        port = int(args[1])

    ip = resolve_host_token(raw_host) or raw_host
    shell.write(f"Trying {ip}...\n")
    state, pinfo = get_port_state(ip, port, "tcp")
    shell.record_packets(_pkt_tcp_connect(ip, port, state))

    if state == "closed":
        shell.write("telnet: Unable to connect to remote host: Connection refused\n")
        return
    if state != "open":
        shell.write("telnet: Unable to connect to remote host: Connection timed out\n")
        return

    host = TARGETS[ip]
    shell.write(f"Connected to {ip}.\nEscape character is '^]'.\n")

    telnet_cfg = host.get("telnet")
    if not telnet_cfg or telnet_cfg.get("port") != port:
        if pinfo and pinfo.get("banner"):
            shell.write(pinfo["banner"] + "\n")
        shell.write("Connection closed by foreign host.\n")
        return

    shell.write("Debian GNU/Linux 10\n")
    users = telnet_cfg.get("users", {})
    for attempt in range(3):
        login_user = shell.read_line(f"{host['short_host']} login: ")
        if login_user is None:
            shell.write("Connection closed by foreign host.\n")
            return
        login_user = login_user.strip()
        pw = shell.read_secret("Password: ")
        if pw is None:
            shell.write("Connection closed by foreign host.\n")
            return
        if login_user in users and users[login_user]["password"] == pw:
            _run_remote_shell(shell, ip, login_user, users[login_user], is_telnet=True)
            return
        shell.write("\nLogin incorrect\n")

    shell.write("Connection closed by foreign host.\n")


# ==============================================================================
# 4. CURL (HTTP / HTTPS with -I, -k, -v)
# ==============================================================================
def handle_curl(shell, args):
    head_only = False
    insecure = False
    verbose = False
    url_raw = None

    for a in args:
        if a in ("-I", "--head"):
            head_only = True
        elif a in ("-k", "--insecure"):
            insecure = True
        elif a in ("-v", "--verbose"):
            verbose = True
        elif a.startswith("-") and len(a) > 1 and not a.startswith("--"):
            if "I" in a:
                head_only = True
            if "k" in a:
                insecure = True
            if "v" in a:
                verbose = True
        elif a.startswith("--"):
            pass
        else:
            url_raw = a

    if not url_raw:
        shell.write("curl: try 'curl --help' for more information\n")
        return

    if "://" not in url_raw:
        url_raw = "http://" + url_raw

    parsed = urlparse(url_raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        shell.write(f'curl: (1) Protocol "{scheme}" not supported\n')
        return

    raw_host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    ip = resolve_host_token(raw_host) or raw_host
    state, pinfo = get_port_state(ip, port, "tcp")
    shell.record_packets(_pkt_tcp_connect(ip, port, state))

    if state == "closed":
        shell.write(f"curl: (7) Failed to connect to {raw_host} port {port} after 1 ms: Couldn't connect to server\n")
        return
    if state != "open":
        shell.write(f"curl: (28) Failed to connect to {raw_host} port {port} after 3001 ms: Timeout was reached\n")
        return

    host = TARGETS[ip]
    http_cfg = host.get("http")
    if not http_cfg or not pinfo or "http" not in pinfo["service"]:
        shell.write("curl: (52) Empty reply from server\n")
        return

    if scheme == "https":
        if port != 443 and "ssl" not in pinfo["service"]:
            shell.write("curl: (35) error:0A00010B:SSL routines::wrong version number\n")
            return
        if http_cfg.get("ssl_expired") and not insecure:
            shell.write(
                "curl: (60) SSL certificate problem: certificate has expired\n"
                "More details here: https://curl.se/docs/sslcerts.html\n\n"
                "curl failed to verify the legitimacy of the server and therefore could not\n"
                "establish a secure connection to it.\n"
            )
            return
    elif scheme == "http" and port == 443:
        shell.write("<html><head><title>400 Bad Request</title></head><body><h1>400 The plain HTTP request was sent to HTTPS port</h1></body></html>\n")
        return

    routes = http_cfg.get("routes", {})
    if path in routes:
        status_code, ctype, body = routes[path]
    else:
        status_code = 404
        ctype = "text/html; charset=iso-8859-1"
        body = (
            '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n'
            f"<html><head><title>404 Not Found</title></head><body>\n"
            f"<h1>Not Found</h1>\n<p>The requested URL {path} was not found on this server.</p>\n"
            "</body></html>\n"
        )

    reason = {200: "OK", 403: "Forbidden", 404: "Not Found"}.get(status_code, "OK")
    date_hdr = datetime.datetime.now(datetime.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    method = "HEAD" if head_only else "GET"

    if verbose:
        shell.write(f"* Connected to {raw_host} ({ip}) port {port}\n")
        if scheme == "https":
            shell.write(f"* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384\n")
            shell.write(f"* Server certificate: CN={host['hostname']}\n")
        shell.write(f"> {method} {path} HTTP/1.1\n> Host: {raw_host}\n> User-Agent: curl/8.5.0\n> Accept: */*\n>\n")
        shell.write(
            f"< HTTP/1.1 {status_code} {reason}\n"
            f"< Date: {date_hdr}\n"
            f"< Server: {http_cfg['server']}\n"
            f"< Content-Length: {len(body.encode('utf-8'))}\n"
            f"< Content-Type: {ctype}\n<\n"
        )
        if not head_only:
            shell.write(body)
        return

    if head_only:
        shell.write(
            f"HTTP/1.1 {status_code} {reason}\n"
            f"Date: {date_hdr}\n"
            f"Server: {http_cfg['server']}\n"
            f"Content-Length: {len(body.encode('utf-8'))}\n"
            f"Content-Type: {ctype}\n\n"
        )
    else:
        shell.write(body)


# ==============================================================================
# 5. SMBCLIENT (-L, -N, -U user, get, put, ls, cd)
# ==============================================================================
def handle_smbclient(shell, args):
    list_mode = False
    no_pass = False
    auth_user = None
    target_unc = None

    i = 0
    while i < len(args):
        a = args[i]
        if a == "-L":
            list_mode = True
            if i + 1 < len(args) and not args[i + 1].startswith("-"):
                target_unc = args[i + 1]
                i += 2
                continue
        elif a == "-N":
            no_pass = True
        elif a == "-U" and i + 1 < len(args):
            auth_user = args[i + 1]
            i += 2
            continue
        elif a.startswith("-"):
            pass
        else:
            target_unc = a
        i += 1

    if not target_unc:
        shell.write("Usage: smbclient [-L //host] [//host/share] [-N] [-U user]\n")
        return

    cleaned = target_unc.lstrip("/\\")
    parts = [p for p in re.split(r"[/\\]", cleaned) if p]
    if not parts:
        shell.write("Invalid target specification\n")
        return

    raw_host = parts[0]
    share_name = parts[1] if len(parts) > 1 else None
    ip = resolve_host_token(raw_host) or raw_host

    state, _ = get_port_state(ip, 445, "tcp")
    shell.record_packets(_pkt_tcp_connect(ip, 445, state))

    if state == "closed":
        shell.write(f"do_connect: Connection to {ip} failed (Error NT_STATUS_CONNECTION_REFUSED)\n")
        return
    if state != "open":
        shell.write(f"do_connect: Connection to {ip} failed (Error NT_STATUS_IO_TIMEOUT)\n")
        return

    host = TARGETS[ip]
    smb_cfg = host.get("smb")
    if not smb_cfg:
        shell.write(f"do_connect: Connection to {ip} failed (Error NT_STATUS_CONNECTION_REFUSED)\n")
        return

    logged_user = None
    if auth_user:
        if "%" in auth_user:
            uname, upass = auth_user.split("%", 1)
        else:
            uname = auth_user
            upass = "" if no_pass else shell.read_secret(f"Password for [CORP\\{uname}]:")
            if upass is None:
                return
        if uname in smb_cfg.get("users", {}) and smb_cfg["users"][uname] == upass:
            logged_user = uname
        else:
            shell.write("session setup failed: NT_STATUS_LOGON_FAILURE\n")
            return
    elif not no_pass:
        pw = shell.read_secret("Password for [WORKGROUP\\root]:")
        if pw is None:
            return

    shares = smb_cfg["shares"]

    if list_mode:
        shell.write("\n\tSharename       Type      Comment\n")
        shell.write("\t---------       ----      -------\n")
        for sname, sdata in shares.items():
            shell.write(f"\t{sname:<15} {sdata['type']:<9} {sdata['comment']}\n")
        shell.write("Reconnecting with SMB1 for workgroup listing.\n")
        shell.write("Unable to connect with SMB1 -- no workgroup available\n")
        return

    if not share_name:
        shell.write("Not enough '\\' characters in service\n")
        return

    matched_key = None
    for sname in shares:
        if sname.lower() == share_name.lower():
            matched_key = sname
            break

    if matched_key is None:
        shell.write("tree connect failed: NT_STATUS_BAD_NETWORK_NAME\n")
        return

    share_obj = shares[matched_key]
    allowed = share_obj.get("anon", False) or (logged_user in share_obj.get("auth_users", []))
    if not allowed:
        shell.write("tree connect failed: NT_STATUS_ACCESS_DENIED\n")
        return

    shell.write('Try "help" to get a list of possible commands.\n')
    cache_key = (ip, matched_key)
    if cache_key not in shell.smb_fs_cache:
        shell.smb_fs_cache[cache_key] = copy.deepcopy(share_obj["files"])
    smb_fs = VirtualFS(shell.smb_fs_cache[cache_key], home_dir="/", default_owner="0")

    while True:
        rel_prompt = "\\" if smb_fs.cwd == "/" else smb_fs.cwd.replace("/", "\\") + "\\"
        line = shell.read_line(f"smb: {rel_prompt}> ")
        if line is None:
            break
        line = line.strip()
        if not line:
            continue
        try:
            sparts = shlex.split(line)
        except ValueError:
            shell.write("syntax error\n")
            continue

        scmd = sparts[0].lower()
        sargs = sparts[1:]

        if scmd in ("exit", "quit", "q"):
            break
        elif scmd in ("ls", "dir"):
            node = smb_fs._get_node(smb_fs.cwd)
            if isinstance(node, dict):
                shell.write("  .                                   D        0  Sun Nov 29 21:00:00 2026\n")
                shell.write("  ..                                  D        0  Sun Nov 29 21:00:00 2026\n")
                for fname in sorted(node.keys()):
                    val = node[fname]
                    if isinstance(val, dict):
                        shell.write(f"  {fname:<35} D        0  Sun Nov 29 21:00:00 2026\n")
                    else:
                        sz = len(val.encode("utf-8"))
                        shell.write(f"  {fname:<35} A {sz:>8}  Sun Nov 29 21:00:00 2026\n")
                shell.write("\n\t\t10485760 blocks of size 4096. 8192000 blocks available\n")
        elif scmd == "cd":
            if not sargs:
                continue
            if smb_fs.chdir(sargs[0].replace("\\", "/")):
                shell.write(f"cd \\{sargs[0]}: NT_STATUS_OBJECT_NAME_NOT_FOUND\n")
        elif scmd == "get":
            if not sargs:
                shell.write("get <filename>\n")
                continue
            rfile = sargs[0].replace("\\", "/")
            lfile = sargs[1] if len(sargs) > 1 else posixpath.basename(rfile)
            content, err = smb_fs.read_file(rfile)
            if err:
                shell.write(f"NT_STATUS_OBJECT_NAME_NOT_FOUND opening remote file \\{sargs[0]}\n")
            else:
                werr = shell.local_fs.write_file(lfile, content)
                if werr:
                    shell.write(werr + "\n")
                else:
                    sz = len(content.encode("utf-8"))
                    shell.write(f"getting file \\{sargs[0]} of size {sz} as {lfile} (45.2 KiloBytes/sec)\n")
        elif scmd == "put":
            if not sargs:
                shell.write("put <local-filename> [remote-filename]\n")
                continue
            lfile = sargs[0]
            rfile = sargs[1].replace("\\", "/") if len(sargs) > 1 else posixpath.basename(lfile)
            content, err = shell.local_fs.read_file(lfile)
            if err:
                shell.write(f"{lfile} does not exist\n")
            else:
                werr = smb_fs.write_file(rfile, content)
                if werr:
                    shell.write(werr + "\n")
                else:
                    sz = len(content.encode("utf-8"))
                    shell.write(f"putting file {lfile} as \\{rfile} ({sz} bytes)\n")
        elif scmd == "help":
            shell.write("ls  dir  cd  get  put  exit  quit\n")
        else:
            shell.write(f"{scmd}: command not found\n")


# ==============================================================================
# 6. PSQL (PostgreSQL Client: \l, \c, \dt, \d <table>, SELECT [WHERE], INSERT)
# ==============================================================================
def _format_psql_table(columns, rows):
    widths = [len(c) for c in columns]
    for r in rows:
        for idx, val in enumerate(r):
            widths[idx] = max(widths[idx], len(str(val)))

    header = " " + " | ".join(f"{c:<{widths[i]}}" for i, c in enumerate(columns))
    sep = "-" + "-+-".join("-" * widths[i] for i in range(len(columns))) + "-"
    lines = [header, sep]
    for r in rows:
        lines.append(" " + " | ".join(f"{str(v):<{widths[i]}}" for i, v in enumerate(r)))
    lines.append(f"({len(rows)} {'row' if len(rows) == 1 else 'rows'})")
    return "\n".join(lines) + "\n"


def handle_psql(shell, args):
    raw_host = "127.0.0.1"
    port = 5432
    user = "root"
    dbname = None

    i = 0
    while i < len(args):
        a = args[i]
        if a == "-h" and i + 1 < len(args):
            raw_host = args[i + 1]
            i += 2
        elif a == "-p" and i + 1 < len(args):
            if not args[i + 1].isdigit():
                shell.write(f'psql: error: invalid port number: "{args[i + 1]}"\n')
                return
            port = int(args[i + 1])
            i += 2
        elif a == "-U" and i + 1 < len(args):
            user = args[i + 1]
            i += 2
        elif a == "-d" and i + 1 < len(args):
            dbname = args[i + 1]
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            if dbname is None:
                dbname = a
            i += 1

    if dbname is None:
        dbname = "postgres"

    ip = resolve_host_token(raw_host) or raw_host
    state, _ = get_port_state(ip, port, "tcp")
    shell.record_packets(_pkt_tcp_connect(ip, port, state))

    if state == "closed":
        shell.write(
            f'psql: error: connection to server at "{ip}", port {port} failed: Connection refused\n'
            "\tIs the server running on that host and accepting TCP/IP connections?\n"
        )
        return
    if state != "open":
        shell.write(f'psql: error: connection to server at "{ip}", port {port} failed: timeout expired\n')
        return

    host = TARGETS[ip]
    pg_cfg = host.get("postgresql")
    if not pg_cfg or pg_cfg.get("port") != port:
        shell.write(f'psql: error: connection to server at "{ip}", port {port} failed: received invalid response to SSL negotiation\n')
        return

    pw = shell.read_secret(f"Password for user {user}: ")
    if pw is None:
        return

    if user not in pg_cfg["users"] or pg_cfg["users"][user] != pw:
        shell.write(
            f'psql: error: connection to server at "{ip}", port {port} failed: '
            f'FATAL:  password authentication failed for user "{user}"\n'
        )
        return

    if ip not in shell.pg_db_cache:
        shell.pg_db_cache[ip] = copy.deepcopy(pg_cfg["databases"])
    dbs = shell.pg_db_cache[ip]

    if dbname not in dbs:
        shell.write(
            f'psql: error: connection to server at "{ip}", port {port} failed: '
            f'FATAL:  database "{dbname}" does not exist\n'
        )
        return

    current_db = dbname
    shell.write("psql (16.4, server 15.6)\n")
    shell.write("SSL connection (protocol: TLSv1.3, cipher: TLS_AES_256_GCM_SHA384, compression: off)\n")
    shell.write('Type "help" for help.\n\n')

    while True:
        line = shell.read_line(f"{current_db}=# ")
        if line is None:
            break
        q = line.strip()
        if not q:
            continue

        if q == r"\q":
            break
        elif q == r"\l":
            rows = [[name, meta["owner"], "UTF8"] for name, meta in dbs.items()]
            shell.write("List of databases\n")
            shell.write(_format_psql_table(["Name", "Owner", "Encoding"], rows) + "\n")
        elif q.startswith(r"\c"):
            cparts = q.split()
            if len(cparts) < 2:
                shell.write(f'You are now connected to database "{current_db}" as user "{user}".\n')
            elif cparts[1] in dbs:
                current_db = cparts[1]
                shell.write(f'You are now connected to database "{current_db}" as user "{user}".\n')
            else:
                shell.write(f'FATAL:  database "{cparts[1]}" does not exist\n')
        elif q == r"\dt":
            tables = dbs[current_db]["tables"]
            if not tables:
                shell.write("Did not find any relations.\n")
            else:
                rows = [["public", tname, "table", dbs[current_db]["owner"]] for tname in sorted(tables.keys())]
                shell.write("List of relations\n")
                shell.write(_format_psql_table(["Schema", "Name", "Type", "Owner"], rows) + "\n")
        elif q.startswith(r"\d "):
            tname = q.split(None, 1)[1].strip().lower()
            tables = dbs[current_db]["tables"]
            if tname not in tables:
                shell.write(f'Did not find any relation named "{tname}".\n')
            else:
                rows = [[col, "text", ""] for col in tables[tname]["columns"]]
                shell.write(f'Table "public.{tname}"\n')
                shell.write(_format_psql_table(["Column", "Type", "Nullable"], rows) + "\n")
        elif q.lower() == "help":
            shell.write("  \\l          list databases\n  \\c <db>     connect to database\n  \\dt         list tables\n  \\d <tbl>    describe table\n  \\q          quit\n")
        elif re.match(r"^insert\s+into\s+", q, re.IGNORECASE):
            m = re.match(
                r"^insert\s+into\s+([a-zA-Z0-9_]+)\s+values\s*\((.+)\)\s*;?$",
                q,
                re.IGNORECASE,
            )
            if not m:
                shell.write("ERROR:  syntax error in INSERT statement\n")
                continue
            tname = m.group(1).lower()
            tables = dbs[current_db]["tables"]
            if tname not in tables:
                shell.write(f'ERROR:  relation "{tname}" does not exist\n')
                continue
            vals = [v.strip().strip("'\"") for v in m.group(2).split(",")]
            tbl = tables[tname]
            if len(vals) != len(tbl["columns"]):
                shell.write(f"ERROR:  INSERT has {len(vals)} values, expected {len(tbl['columns'])}\n")
                continue
            tbl["rows"].append(vals)
            shell.write("INSERT 0 1\n")
        else:
            m = re.match(
                r"^select\s+(.+?)\s+from\s+([a-zA-Z0-9_]+)(?:\s+where\s+([a-zA-Z0-9_]+)\s*=\s*'?([^';]+)'?)?\s*;?$",
                q,
                re.IGNORECASE,
            )
            if not m:
                shell.write(f'ERROR:  syntax error at or near "{q.split()[0]}"\n')
                continue
            col_spec = m.group(1).strip()
            tname = m.group(2).lower()
            wcol = m.group(3).lower() if m.group(3) else None
            wval = m.group(4).strip() if m.group(4) is not None else None

            tables = dbs[current_db]["tables"]
            if tname not in tables:
                shell.write(f'ERROR:  relation "{tname}" does not exist\n')
                continue
            tbl = tables[tname]
            rows = tbl["rows"]

            if wcol:
                if wcol not in tbl["columns"]:
                    shell.write(f'ERROR:  column "{wcol}" does not exist\n')
                    continue
                widx = tbl["columns"].index(wcol)
                rows = [r for r in rows if r[widx].lower() == wval.lower()]

            if col_spec == "*":
                shell.write(_format_psql_table(tbl["columns"], rows) + "\n")
            else:
                req_cols = [c.strip().lower() for c in col_spec.split(",")]
                col_indices = []
                bad_col = None
                for rc in req_cols:
                    if rc in tbl["columns"]:
                        col_indices.append(tbl["columns"].index(rc))
                    else:
                        bad_col = rc
                        break
                if bad_col:
                    shell.write(f'ERROR:  column "{bad_col}" does not exist\n')
                else:
                    sel_cols = [tbl["columns"][idx] for idx in col_indices]
                    sel_rows = [[r[idx] for idx in col_indices] for r in rows]
                    shell.write(_format_psql_table(sel_cols, sel_rows) + "\n")


# ==============================================================================
# 7. SNMPWALK
# ==============================================================================
def handle_snmpwalk(shell, args):
    version = None
    community = None
    raw_host = None

    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-v1", "-v2c"):
            version = a[2:]
            i += 1
        elif a == "-v" and i + 1 < len(args):
            version = args[i + 1]
            i += 2
        elif a == "-c" and i + 1 < len(args):
            community = args[i + 1]
            i += 2
        elif a.startswith("-c") and len(a) > 2:
            community = a[2:]
            i += 1
        elif a.startswith("-"):
            i += 1
        else:
            if raw_host is None:
                raw_host = a
            i += 1

    if not raw_host or not community:
        shell.write("USAGE: snmpwalk -v1 -c <community> <host>\n")
        return

    if version and version not in ("1", "2c"):
        shell.write(f"Invalid version specified after -v flag: {version}\n")
        return

    ip = resolve_host_token(raw_host) or raw_host
    sp = random.randint(42000, 61000)
    pkts = [f"{_ts()} IP {ATTACKER_IP}.{sp} > {ip}.161: UDP, length 42"]

    state, _ = get_port_state(ip, 161, "udp")
    if state != "open":
        if state == "closed":
            pkts.append(f"{_ts()} IP {ip}.161 > {ATTACKER_IP}.{sp}: ICMP port unreachable, length 36")
        shell.record_packets(pkts)
        shell.write(f"Timeout: No Response from {ip}\n")
        return

    snmp_cfg = TARGETS[ip].get("snmp")
    if not snmp_cfg or snmp_cfg["community"] != community:
        shell.record_packets(pkts)
        shell.write(f"Timeout: No Response from {ip}\n")
        return

    pkts.append(f"{_ts()} IP {ip}.161 > {ATTACKER_IP}.{sp}: UDP, length 256")
    shell.record_packets(pkts)
    for oid_line in snmp_cfg["oids"]:
        shell.write(oid_line + "\n")


# ==============================================================================
# 8. NETCAT (nc)
# ==============================================================================
def handle_nc(shell, args):
    zero_io = False
    verbose = False
    pos = []

    for a in args:
        if a.startswith("-") and len(a) > 1:
            if "z" in a:
                zero_io = True
            if "v" in a:
                verbose = True
        else:
            pos.append(a)

    if len(pos) < 2 or not pos[1].isdigit():
        shell.write("usage: nc [-nvz] destination port\n")
        return

    raw_host = pos[0]
    port = int(pos[1])
    ip = resolve_host_token(raw_host) or raw_host

    state, pinfo = get_port_state(ip, port, "tcp")
    shell.record_packets(_pkt_tcp_connect(ip, port, state))

    if state == "closed":
        if verbose or zero_io:
            shell.write(f"nc: connect to {ip} port {port} (tcp) failed: Connection refused\n")
        else:
            shell.write(f"(UNKNOWN) [{ip}] {port} (?) : Connection refused\n")
        return
    if state != "open":
        shell.write(f"nc: connect to {ip} port {port} (tcp) timed out: Operation now in progress\n")
        return

    svc = pinfo["service"] if pinfo else "unknown"
    if zero_io:
        shell.write(f"Connection to {ip} {port} port [tcp/{svc}] succeeded!\n")
        return

    if verbose:
        shell.write(f"Connection to {ip} {port} port [tcp/{svc}] succeeded!\n")

    banner = pinfo.get("banner", "") if pinfo else ""
    if banner:
        shell.write(banner + "\n")
        return

    if "http" in svc and port == 80:
        req = shell.read_line("")
        if req and req.upper().startswith(("GET ", "HEAD ")):
            http_cfg = TARGETS[ip].get("http", {})
            shell.write(f"HTTP/1.1 200 OK\nServer: {http_cfg.get('server', 'Apache')}\nConnection: close\n\n")
