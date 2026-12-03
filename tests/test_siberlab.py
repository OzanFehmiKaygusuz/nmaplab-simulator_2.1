"""Automated regression tests for SiberLab Practice Sandbox v2.1."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from siberlab.shell import KaliShell


def run_session(lines):
    it = iter(lines)
    out = []
    prompts = []

    def fake_in(prompt):
        prompts.append(prompt)
        try:
            return next(it)
        except StopIteration:
            return None

    sh = KaliShell(input_fn=fake_in, secret_fn=fake_in, output_fn=out.append)
    sh.run()
    return "".join(out), prompts


class TestSiberLabSandbox(unittest.TestCase):
    def test_clean_prompt_and_credentials_file(self):
        out, prompts = run_session(["exit"])
        self.assertEqual(out, "")
        self.assertEqual(prompts, ["root@kali:~# "])

        out, _ = run_session(["ls", "cat credentials.txt", "cat targets.txt", "exit"])
        self.assertIn("credentials.txt", out)
        self.assertIn("webadmin : web123", out)
        self.assertIn("pgadmin  : pg123", out)
        self.assertNotIn("FLAG{", out)

    def test_local_posix_commands(self):
        out, _ = run_session([
            "echo hello sandbox > note.txt",
            "cat note.txt",
            "grep sandbox note.txt",
            "mkdir work",
            "touch work/a.txt",
            "ls work",
            "rm work/a.txt",
            "rm -r work",
            "rm note.txt",
            "exit",
        ])
        self.assertIn("hello sandbox", out)
        self.assertIn("a.txt", out)

    def test_nmap_and_tcpdump(self):
        out, _ = run_session([
            "nmap -sS -sV -sC 192.168.1.10",
            "nmap 192.168.1.30",
            "nmap -Pn -sS -sV 192.168.1.30",
            "nmap -sU -sV -p 161 192.168.1.20",
            "tcpdump",
            "exit",
        ])
        self.assertIn("Apache httpd 2.4.52", out)
        self.assertIn("Host seems down", out)
        self.assertIn("PostgreSQL DB 15.6", out)
        self.assertIn("161/udp", out)
        self.assertNotIn("Flags [P.]", out)

    def test_ftp_full_operations(self):
        out, prompts = run_session([
            "ftp 192.168.1.40", "anonymous", "",
            "ls", "get readme.txt", "cd uploads", "mkdir testdir",
            "put sample.txt", "ls", "delete sample.txt", "exit",
            "cat readme.txt", "exit",
        ])
        self.assertIn("230 Login successful.", out)
        self.assertIn('"/uploads/testdir" created', out)
        self.assertIn("150 Ok to send data.", out)
        self.assertIn("250 Delete operation successful.", out)
        self.assertIn("FTP File Transfer Practice Server", out)
        self.assertIn("ftp> ", prompts)

    def test_ssh_admin_tools_and_logs(self):
        out, prompts = run_session([
            "ssh webadmin@192.168.1.10", "web123",
            "ps", "ss", "grep Failed /var/log/auth.log",
            "tail -n 1 /var/log/apache2/access.log",
            "touch mytest.txt", "exit",
            "ssh webadmin@192.168.1.10", "web123",
            "ls", "exit",
            "ssh -p 2222 dbadmin@192.168.1.30", "db123",
            "cat /etc/iptables/rules.v4", "exit",
            "exit",
        ])
        self.assertIn("apache2", out)
        self.assertIn("0.0.0.0:443", out)
        self.assertIn("Failed password for invalid user admin", out)
        self.assertIn("mytest.txt", out)
        self.assertIn("-A INPUT -p icmp", out)
        self.assertIn("webadmin@web-prod:~$ ", prompts)
        self.assertIn("dbadmin@fw-db:~$ ", prompts)

    def test_telnet_practice(self):
        out, prompts = run_session([
            "telnet 192.168.1.40", "ops", "ops123",
            "cat /etc/vsftpd.conf", "ss", "exit", "exit",
        ])
        self.assertIn("anonymous_enable=YES", out)
        self.assertIn("0.0.0.0:21", out)
        self.assertIn("ops@legacy-ftp:~$ ", prompts)

    def test_curl_modes(self):
        out, _ = run_session([
            "curl -I http://192.168.1.10",
            "curl http://192.168.1.10/api/health",
            "curl -v https://192.168.1.10/robots.txt",
            "curl https://192.168.1.40",
            "curl -k https://192.168.1.40/status",
            "exit",
        ])
        self.assertIn("HTTP/1.1 200 OK", out)
        self.assertIn('"status":"ok"', out)
        self.assertIn("TLSv1.3", out)
        self.assertIn("curl: (60) SSL certificate problem: certificate has expired", out)
        self.assertIn("Active connections: 2", out)

    def test_smb_anon_auth_and_put(self):
        out, _ = run_session([
            "smbclient -L //192.168.1.20 -N",
            "smbclient //192.168.1.20/IT-Docs -N",
            "smbclient //192.168.1.20/IT-Docs -U smbuser", "smb123",
            "ls", "get maintenance_checklist.txt", "exit",
            "smbclient //192.168.1.20/Public -N",
            "put sample.txt", "ls", "exit",
            "cat maintenance_checklist.txt",
            "exit",
        ])
        self.assertIn("IT-Docs", out)
        self.assertIn("NT_STATUS_ACCESS_DENIED", out)
        self.assertIn("putting file sample.txt", out)
        self.assertIn("Weekly Maintenance Checklist", out)

    def test_psql_select_where_insert(self):
        out, prompts = run_session([
            "psql -h 192.168.1.30 -U pgadmin -d lab_db", "pg123",
            r"\l", r"\dt", r"\d servers",
            "SELECT hostname, ip FROM servers WHERE id = 1;",
            "INSERT INTO users VALUES (5, 'tester', 'qa', 'true');",
            "SELECT * FROM users WHERE username = 'tester';",
            r"\q", "exit",
        ])
        self.assertIn("lab_db=# ", prompts)
        self.assertIn('Table "public.servers"', out)
        self.assertIn("web-prod.local", out)
        self.assertIn("INSERT 0 1", out)
        self.assertIn("tester", out)

    def test_snmp_and_nc(self):
        out, _ = run_session([
            "snmpwalk -v1 -c public 192.168.1.20",
            "nc 192.168.1.10 22",
            "nc -zv 192.168.1.30 2222",
            "nc -zv 192.168.1.30 8080",
            "exit",
        ])
        self.assertIn("DC01.corp.local", out)
        self.assertIn("SSH-2.0-OpenSSH_8.9p1", out)
        self.assertIn("2222 port [tcp/ssh] succeeded!", out)
        self.assertIn("timed out", out)


if __name__ == "__main__":
    unittest.main()
