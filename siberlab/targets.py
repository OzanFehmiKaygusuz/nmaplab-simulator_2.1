"""Virtual lab network topology, services, logs, and practice data (no CTF elements)."""

import copy

ATTACKER_IP = "192.168.1.5"

TARGETS = {
    "192.168.1.10": {
        "hostname": "web-prod.local",
        "short_host": "web-prod",
        "mac": "00:0C:29:4A:11:8F (VMware)",
        "os": "Linux 5.15 (Ubuntu 22.04 LTS)",
        "uname": "Linux web-prod 5.15.0-113-generic #123-Ubuntu SMP x86_64 GNU/Linux",
        "os_cpe": "cpe:/o:linux:linux_kernel:5.15",
        "ttl": 64,
        "icmp_allowed": True,
        "default_closed_state": "closed",
        "processes": [
            "root         1  0.0  0.2 166420 11204 ?        Ss   Nov25   0:04 /sbin/init",
            "root       412  0.0  0.1  15420  5820 ?        Ss   Nov25   0:01 sshd: /usr/sbin/sshd -D",
            "root       588  0.0  0.3 201844 14890 ?        Ss   Nov25   0:03 /usr/sbin/apache2 -k start",
            "www-data   591  0.1  0.4 202410 18340 ?        S    Nov25   0:12 /usr/sbin/apache2 -k start",
            "mysql      704  0.2  2.8 984220 112400 ?       Ssl  Nov25   1:44 /usr/sbin/mysqld",
        ],
        "listeners": [
            "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process",
            "tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*         users:((\"sshd\",pid=412,fd=3))",
            "tcp   LISTEN 0      511    0.0.0.0:80          0.0.0.0:*         users:((\"apache2\",pid=588,fd=4))",
            "tcp   LISTEN 0      511    0.0.0.0:443         0.0.0.0:*         users:((\"apache2\",pid=588,fd=6))",
            "tcp   LISTEN 0      151    127.0.0.1:3306      0.0.0.0:*         users:((\"mysqld\",pid=704,fd=21))",
        ],
        "ports": {
            22: {
                "proto": "tcp",
                "state": "open",
                "service": "ssh",
                "version": "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)",
                "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
                "scripts": [
                    "| ssh-hostkey:",
                    "|   3072 a1:2b:3c:4d:5e:6f:70:81:92:a3:b4:c5:d6:e7:f8:09 (RSA)",
                    "|   256 12:34:56:78:9a:bc:de:f0:11:22:33:44:55:66:77:88 (ECDSA)",
                    "|_  256 fe:dc:ba:98:76:54:32:10:aa:bb:cc:dd:ee:ff:00:11 (ED25519)",
                ],
            },
            80: {
                "proto": "tcp",
                "state": "open",
                "service": "http",
                "version": "Apache httpd 2.4.52 ((Ubuntu))",
                "banner": "",
                "scripts": [
                    "|_http-server-header: Apache/2.4.52 (Ubuntu)",
                    "|_http-title: Web Production Portal",
                ],
            },
            443: {
                "proto": "tcp",
                "state": "open",
                "service": "ssl/http",
                "version": "Apache httpd 2.4.52 ((Ubuntu))",
                "banner": "",
                "scripts": [
                    "|_http-server-header: Apache/2.4.52 (Ubuntu)",
                    "|_http-title: Web Production Portal",
                    "| ssl-cert: Subject: commonName=web-prod.local",
                    "| Not valid before: 2025-02-10T00:00:00",
                    "|_Not valid after:  2027-02-10T23:59:59",
                ],
            },
            3306: {
                "proto": "tcp",
                "state": "filtered",
                "service": "mysql",
                "version": "",
                "banner": "",
                "scripts": [],
            },
            53: {
                "proto": "udp",
                "state": "open|filtered",
                "service": "domain",
                "version": "ISC BIND 9.18.18",
                "banner": "",
                "scripts": [],
            },
        },
        "http": {
            "server": "Apache/2.4.52 (Ubuntu)",
            "ssl_expired": False,
            "routes": {
                "/": (
                    200,
                    "text/html; charset=UTF-8",
                    "<!DOCTYPE html>\n<html>\n<head><title>Web Production Portal</title></head>\n"
                    "<body>\n<h1>Web Production Portal</h1>\n<p>Apache/2.4.52 (Ubuntu) - Service Active</p>\n</body>\n</html>\n",
                ),
                "/robots.txt": (
                    200,
                    "text/plain",
                    "User-agent: *\nDisallow: /admin\nDisallow: /server-status\n",
                ),
                "/admin": (
                    403,
                    "text/html; charset=iso-8859-1",
                    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
                    "<html><head><title>403 Forbidden</title></head><body>\n"
                    "<h1>Forbidden</h1>\n<p>You don't have permission to access /admin on this server.</p>\n"
                    "</body></html>\n",
                ),
                "/api/health": (
                    200,
                    "application/json",
                    '{"status":"ok","service":"web-prod","uptime_sec":418220,"db_host":"192.168.1.30"}\n',
                ),
                "/server-status": (
                    200,
                    "text/plain",
                    "Apache Server Status for web-prod.local\n"
                    "Server Version: Apache/2.4.52 (Ubuntu) OpenSSL/3.0.2\n"
                    "Total accesses: 14820 - Total Traffic: 94.2 MB\n"
                    "2 requests currently being processed, 8 idle workers\n",
                ),
            },
        },
        "ssh": {
            "port": 22,
            "users": {
                "webadmin": {
                    "password": "web123",
                    "uid": 1001,
                    "gid": 1001,
                    "groups": "1001(webadmin),33(www-data),4(adm)",
                    "home": "/home/webadmin",
                }
            },
        },
        "fs": {
            "etc": {
                "hostname": "web-prod\n",
                "hosts": "127.0.0.1 localhost\n192.168.1.10 web-prod.local\n192.168.1.30 fw-db.internal\n",
                "ssh": {
                    "sshd_config": (
                        "Port 22\n"
                        "PermitRootLogin no\n"
                        "PasswordAuthentication yes\n"
                        "PubkeyAuthentication yes\n"
                        "MaxAuthTries 3\n"
                    ),
                },
                "apache2": {
                    "sites-enabled": {
                        "000-default.conf": (
                            "<VirtualHost *:80>\n"
                            "    ServerName web-prod.local\n"
                            "    DocumentRoot /var/www/html\n"
                            "    ErrorLog /var/log/apache2/error.log\n"
                            "    CustomLog /var/log/apache2/access.log combined\n"
                            "</VirtualHost>\n"
                        ),
                    }
                },
            },
            "var": {
                "www": {
                    "html": {
                        "index.html": "<h1>Web Production Portal</h1>\n",
                        "robots.txt": "User-agent: *\nDisallow: /admin\nDisallow: /server-status\n",
                    }
                },
                "log": {
                    "auth.log": (
                        "Nov 29 18:10:04 web-prod sshd[2201]: Failed password for invalid user admin from 192.168.1.55 port 51204 ssh2\n"
                        "Nov 29 18:10:07 web-prod sshd[2201]: Failed password for invalid user root from 192.168.1.55 port 51208 ssh2\n"
                        "Nov 29 19:02:15 web-prod sshd[2410]: Accepted password for webadmin from 192.168.1.5 port 49812 ssh2\n"
                    ),
                    "apache2": {
                        "access.log": (
                            '192.168.1.5 - - [29/Nov/2026:19:15:10 +0300] "GET / HTTP/1.1" 200 182 "-" "curl/8.5.0"\n'
                            '192.168.1.5 - - [29/Nov/2026:19:15:22 +0300] "GET /robots.txt HTTP/1.1" 200 54 "-" "curl/8.5.0"\n'
                            '192.168.1.55 - - [29/Nov/2026:19:16:01 +0300] "GET /admin HTTP/1.1" 403 277 "-" "Mozilla/5.0"\n'
                        ),
                        "error.log": (
                            "[Sun Nov 29 19:16:01.412 2026] [authz_core:error] [client 192.168.1.55] AH01630: client denied by server configuration: /var/www/html/admin\n"
                        ),
                    },
                },
            },
            "home": {
                "webadmin": {
                    "deploy.sh": (
                        "#!/bin/bash\n"
                        "systemctl reload apache2\n"
                        "curl -s http://127.0.0.1/api/health\n"
                    ),
                }
            },
        },
    },
    "192.168.1.20": {
        "hostname": "dc01.corp.local",
        "short_host": "DC01",
        "mac": "00:50:56:9B:22:1C (VMware)",
        "os": "Microsoft Windows Server 2019 (10.0.17763)",
        "uname": "Windows_NT DC01 10.0 17763 x86_64",
        "os_cpe": "cpe:/o:microsoft:windows_server_2019",
        "ttl": 128,
        "icmp_allowed": True,
        "default_closed_state": "closed",
        "ports": {
            53: {
                "proto": "tcp",
                "state": "open",
                "service": "domain",
                "version": "Simple DNS Plus",
                "banner": "",
                "scripts": [],
            },
            88: {
                "proto": "tcp",
                "state": "open",
                "service": "kerberos-sec",
                "version": "Microsoft Windows Kerberos",
                "banner": "",
                "scripts": [],
            },
            135: {
                "proto": "tcp",
                "state": "open",
                "service": "msrpc",
                "version": "Microsoft Windows RPC",
                "banner": "",
                "scripts": [],
            },
            139: {
                "proto": "tcp",
                "state": "open",
                "service": "netbios-ssn",
                "version": "Microsoft Windows netbios-ssn",
                "banner": "",
                "scripts": [],
            },
            389: {
                "proto": "tcp",
                "state": "open",
                "service": "ldap",
                "version": "Microsoft Windows Active Directory LDAP (Domain: corp.local)",
                "banner": "",
                "scripts": [],
            },
            445: {
                "proto": "tcp",
                "state": "open",
                "service": "microsoft-ds",
                "version": "Windows Server 2019 Standard 17763 microsoft-ds",
                "banner": "",
                "scripts": [
                    "| smb-os-discovery:",
                    "|   OS: Windows Server 2019 Standard 17763",
                    "|   Computer name: DC01",
                    "|_  Domain name: corp.local",
                    "| smb2-security-mode:",
                    "|_  3:1:1: Message signing enabled and required",
                ],
            },
            3389: {
                "proto": "tcp",
                "state": "open",
                "service": "ms-wbt-server",
                "version": "Microsoft Terminal Services",
                "banner": "",
                "scripts": [
                    "| ssl-cert: Subject: commonName=DC01.corp.local",
                    "| Not valid before: 2026-06-15T00:00:00",
                    "|_Not valid after:  2027-06-15T00:00:00",
                ],
            },
            161: {
                "proto": "udp",
                "state": "open",
                "service": "snmp",
                "version": "SNMPv1 server (public)",
                "banner": "",
                "scripts": [],
            },
        },
        "snmp": {
            "community": "public",
            "oids": [
                'SNMPv2-MIB::sysDescr.0 = STRING: Hardware: Intel64 Family 6 Model 85 Stepping 7 AT/AT COMPATIBLE - Software: Windows Version 6.3 (Build 17763 Multiprocessor Free)',
                'SNMPv2-MIB::sysObjectID.0 = OID: SNMPv2-SMI::enterprises.311.1.1.3.1.2',
                'DISMAN-EVENT-MIB::sysUpTimeInstance = Timeticks: (48291040) 5 days, 14:08:30.40',
                'SNMPv2-MIB::sysContact.0 = STRING: netops@corp.local',
                'SNMPv2-MIB::sysName.0 = STRING: DC01.corp.local',
                'SNMPv2-MIB::sysLocation.0 = STRING: Server-Room-Rack-02',
                'IF-MIB::ifDescr.1 = STRING: Software Loopback Interface 1',
                'IF-MIB::ifDescr.2 = STRING: Intel(R) PRO/1000 MT Network Connection',
                'HOST-RESOURCES-MIB::hrSWRunName.412 = STRING: "dns.exe"',
                'HOST-RESOURCES-MIB::hrSWRunName.680 = STRING: "lsass.exe"',
                'HOST-RESOURCES-MIB::hrSWRunName.904 = STRING: "snmp.exe"',
            ],
        },
        "smb": {
            "users": {
                "smbuser": "smb123",
            },
            "shares": {
                "ADMIN$": {"type": "Disk", "comment": "Remote Admin", "anon": False, "auth_users": [], "files": {}},
                "C$": {"type": "Disk", "comment": "Default share", "anon": False, "auth_users": [], "files": {}},
                "IPC$": {"type": "IPC", "comment": "Remote IPC", "anon": False, "auth_users": [], "files": {}},
                "NETLOGON": {"type": "Disk", "comment": "Logon server share", "anon": False, "auth_users": [], "files": {}},
                "SYSVOL": {"type": "Disk", "comment": "Logon server share", "anon": False, "auth_users": [], "files": {}},
                "Public": {
                    "type": "Disk",
                    "comment": "Anonymous Read/Write Practice Share",
                    "anon": True,
                    "auth_users": ["smbuser"],
                    "files": {
                        "network_map.txt": (
                            "Lab Subnet: 192.168.1.0/24\n"
                            "192.168.1.10 - web-prod.local (Ubuntu / Apache / SSH)\n"
                            "192.168.1.20 - dc01.corp.local (Windows Server / SMB / SNMP)\n"
                            "192.168.1.30 - fw-db.internal (Debian / iptables / SSH:2222 / PostgreSQL)\n"
                            "192.168.1.40 - legacy-ftp.local (Debian / FTP / Telnet / Expired HTTPS)\n"
                        ),
                        "policies": {
                            "firewall_policy.txt": "ICMP echo is blocked on database tier (192.168.1.30).\n",
                        },
                    },
                },
                "IT-Docs": {
                    "type": "Disk",
                    "comment": "Authenticated IT Share",
                    "anon": False,
                    "auth_users": ["smbuser"],
                    "files": {
                        "maintenance_checklist.txt": (
                            "Weekly Maintenance Checklist\n"
                            "1. Check SSL certificate expiration dates on all HTTPS servers.\n"
                            "2. Verify PostgreSQL backups on 192.168.1.30.\n"
                            "3. Audit anonymous FTP access on legacy hosts.\n"
                        ),
                    },
                },
            },
        },
    },
    "192.168.1.30": {
        "hostname": "fw-db.internal",
        "short_host": "fw-db",
        "mac": "08:00:27:7E:51:AA (Oracle VirtualBox)",
        "os": "Linux 6.1 (Debian 12)",
        "uname": "Linux fw-db 6.1.0-23-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.99-1 x86_64 GNU/Linux",
        "os_cpe": "cpe:/o:linux:linux_kernel:6.1",
        "ttl": 64,
        "icmp_allowed": False,
        "default_closed_state": "filtered",
        "processes": [
            "root         1  0.0  0.2 165120 10840 ?        Ss   Nov20   0:05 /sbin/init",
            "root       390  0.0  0.1  15210  5400 ?        Ss   Nov20   0:01 sshd: /usr/sbin/sshd -D -p 2222",
            "postgres   612  0.3  1.9 412800 78400 ?        Ss   Nov20   2:14 /usr/lib/postgresql/15/bin/postgres",
            "ntp        702  0.0  0.1  24100  3200 ?        Ss   Nov20   0:02 /usr/sbin/ntpd -p /run/ntpd.pid",
        ],
        "listeners": [
            "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process",
            "tcp   LISTEN 0      128    0.0.0.0:2222        0.0.0.0:*         users:((\"sshd\",pid=390,fd=3))",
            "tcp   LISTEN 0      244    0.0.0.0:5432        0.0.0.0:*         users:((\"postgres\",pid=612,fd=6))",
            "udp   UNCONN 0      0      0.0.0.0:123         0.0.0.0:*         users:((\"ntpd\",pid=702,fd=16))",
        ],
        "ports": {
            2222: {
                "proto": "tcp",
                "state": "open",
                "service": "ssh",
                "version": "OpenSSH 9.2p1 Debian 2+deb12u2",
                "banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2",
                "scripts": [
                    "| ssh-hostkey:",
                    "|_  256 77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66 (ED25519)",
                ],
            },
            5432: {
                "proto": "tcp",
                "state": "open",
                "service": "postgresql",
                "version": "PostgreSQL DB 15.6",
                "banner": "",
                "scripts": [
                    "| ssl-cert: Subject: commonName=fw-db.internal",
                    "| Not valid before: 2025-06-01T00:00:00",
                    "|_Not valid after:  2027-06-01T23:59:59",
                ],
            },
            8080: {
                "proto": "tcp",
                "state": "filtered",
                "service": "http-proxy",
                "version": "",
                "banner": "",
                "scripts": [],
            },
            123: {
                "proto": "udp",
                "state": "open",
                "service": "ntp",
                "version": "NTP v4",
                "banner": "",
                "scripts": [],
            },
        },
        "ssh": {
            "port": 2222,
            "users": {
                "dbadmin": {
                    "password": "db123",
                    "uid": 1000,
                    "gid": 1000,
                    "groups": "1000(dbadmin),114(postgres)",
                    "home": "/home/dbadmin",
                }
            },
        },
        "fs": {
            "etc": {
                "hostname": "fw-db\n",
                "hosts": "127.0.0.1 localhost\n192.168.1.30 fw-db.internal\n",
                "iptables": {
                    "rules.v4": (
                        "*filter\n"
                        ":INPUT DROP [0:0]\n"
                        "-A INPUT -p icmp --icmp-type echo-request -j DROP\n"
                        "-A INPUT -p tcp --dport 2222 -j ACCEPT\n"
                        "-A INPUT -p tcp --dport 5432 -j ACCEPT\n"
                        "-A INPUT -p udp --dport 123 -j ACCEPT\n"
                        "COMMIT\n"
                    ),
                },
                "postgresql": {
                    "pg_hba.conf": (
                        "# TYPE  DATABASE        USER            ADDRESS                 METHOD\n"
                        "local   all             postgres                                peer\n"
                        "host    all             all             192.168.1.0/24          scram-sha-256\n"
                    ),
                },
            },
            "var": {
                "log": {
                    "postgresql.log": (
                        "2026-11-29 18:45:01 +03 [612] LOG:  database system is ready to accept connections\n"
                        "2026-11-29 19:20:14 +03 [1044] LOG:  connection authorized: user=pgadmin database=lab_db SSL enabled\n"
                    ),
                }
            },
            "home": {
                "dbadmin": {
                    "backup.sh": (
                        "#!/bin/bash\n"
                        "pg_dump -U pgadmin lab_db > /tmp/lab_db.sql\n"
                    ),
                }
            },
        },
        "postgresql": {
            "port": 5432,
            "users": {
                "pgadmin": "pg123",
            },
            "databases": {
                "postgres": {
                    "owner": "postgres",
                    "tables": {},
                },
                "lab_db": {
                    "owner": "pgadmin",
                    "tables": {
                        "servers": {
                            "columns": ["id", "hostname", "ip", "os"],
                            "rows": [
                                ["1", "web-prod.local", "192.168.1.10", "Ubuntu 22.04"],
                                ["2", "dc01.corp.local", "192.168.1.20", "Windows Server 2019"],
                                ["3", "fw-db.internal", "192.168.1.30", "Debian 12"],
                                ["4", "legacy-ftp.local", "192.168.1.40", "Debian 10"],
                            ],
                        },
                        "users": {
                            "columns": ["id", "username", "role", "active"],
                            "rows": [
                                ["1", "webadmin", "sysadmin", "true"],
                                ["2", "dbadmin", "dba", "true"],
                                ["3", "ops", "operator", "true"],
                                ["4", "smbuser", "staff", "true"],
                            ],
                        },
                        "access_logs": {
                            "columns": ["id", "timestamp", "client_ip", "service", "status"],
                            "rows": [
                                ["101", "2026-11-29 18:10:04", "192.168.1.55", "ssh", "FAILED"],
                                ["102", "2026-11-29 19:02:15", "192.168.1.5", "ssh", "OK"],
                                ["103", "2026-11-29 19:20:14", "192.168.1.5", "postgresql", "OK"],
                            ],
                        },
                    },
                },
            },
        },
    },
    "192.168.1.40": {
        "hostname": "legacy-ftp.local",
        "short_host": "legacy-ftp",
        "mac": "52:54:00:3A:90:12 (QEMU/KVM)",
        "os": "Linux 4.19 (Debian 10 Buster)",
        "uname": "Linux legacy-ftp 4.19.0-25-amd64 #1 SMP Debian 4.19.289-2 x86_64 GNU/Linux",
        "os_cpe": "cpe:/o:linux:linux_kernel:4.19",
        "ttl": 64,
        "icmp_allowed": True,
        "default_closed_state": "closed",
        "processes": [
            "root         1  0.0  0.1 102440  7120 ?        Ss   Nov18   0:03 /sbin/init",
            "root       310  0.0  0.1  11420  2840 ?        Ss   Nov18   0:01 /usr/sbin/vsftpd /etc/vsftpd.conf",
            "root       342  0.0  0.1   8940  1920 ?        Ss   Nov18   0:00 /usr/sbin/inetd",
            "www-data   418  0.0  0.2  34120  6420 ?        S    Nov18   0:04 nginx: worker process",
        ],
        "listeners": [
            "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process",
            "tcp   LISTEN 0      32     0.0.0.0:21          0.0.0.0:*         users:((\"vsftpd\",pid=310,fd=3))",
            "tcp   LISTEN 0      64     0.0.0.0:23          0.0.0.0:*         users:((\"inetd\",pid=342,fd=4))",
            "tcp   LISTEN 0      511    0.0.0.0:443         0.0.0.0:*         users:((\"nginx\",pid=418,fd=6))",
        ],
        "ports": {
            21: {
                "proto": "tcp",
                "state": "open",
                "service": "ftp",
                "version": "vsftpd 2.3.4",
                "banner": "220 (vsFTPd 2.3.4)",
                "scripts": [
                    "| ftp-anon: Anonymous FTP login allowed (FTP code 230)",
                    "|_-rw-r--r--    1 0        0             174 readme.txt",
                ],
            },
            23: {
                "proto": "tcp",
                "state": "open",
                "service": "telnet",
                "version": "Linux telnetd",
                "banner": "Debian GNU/Linux 10\r\nlegacy-ftp login:",
                "scripts": [],
            },
            443: {
                "proto": "tcp",
                "state": "open",
                "service": "ssl/http",
                "version": "nginx 1.14.2",
                "banner": "",
                "scripts": [
                    "|_http-server-header: nginx/1.14.2",
                    "|_http-title: Legacy Admin Panel",
                    "| ssl-cert: Subject: commonName=legacy-ftp.local",
                    "| Not valid before: 2022-05-01T00:00:00",
                    "|_Not valid after:  2024-05-01T23:59:59",
                ],
            },
        },
        "ftp": {
            "port": 21,
            "banner": "220 (vsFTPd 2.3.4)",
            "allow_anonymous": True,
            "users": {
                "ops": "ops123",
            },
            "fs": {
                "readme.txt": (
                    "FTP File Transfer Practice Server (vsFTPd 2.3.4)\n"
                    "Supported commands: ls, cd, pwd, get, put, mkdir, delete, exit\n"
                    "Use /uploads directory to test file uploads.\n"
                ),
                "logs": {
                    "vsftpd.log": (
                        "Sun Nov 29 18:30:11 2026 [pid 812] CONNECT: Client \"192.168.1.5\"\n"
                        "Sun Nov 29 18:30:14 2026 [pid 811] [ftp] OK LOGIN: Client \"192.168.1.5\", anon password \"\"\n"
                    ),
                },
                "uploads": {},
            },
        },
        "telnet": {
            "port": 23,
            "users": {
                "ops": {
                    "password": "ops123",
                    "uid": 1000,
                    "gid": 1000,
                    "groups": "1000(ops),24(cdrom)",
                    "home": "/home/ops",
                }
            },
        },
        "http": {
            "server": "nginx/1.14.2",
            "ssl_expired": True,
            "routes": {
                "/": (
                    200,
                    "text/html",
                    "<!DOCTYPE html>\n<html>\n<head><title>Legacy Admin Panel</title></head>\n"
                    "<body>\n<h1>Legacy Admin Panel</h1>\n<p>nginx/1.14.2 (TLS certificate expired on 2024-05-01)</p>\n</body>\n</html>\n",
                ),
                "/robots.txt": (
                    200,
                    "text/plain",
                    "User-agent: *\nDisallow: /status\n",
                ),
                "/status": (
                    200,
                    "text/plain",
                    "Active connections: 2\n"
                    "server accepts handled requests\n"
                    " 1042 1042 2918\n"
                    "Reading: 0 Writing: 1 Waiting: 1\n",
                ),
            },
        },
        "fs": {
            "etc": {
                "hostname": "legacy-ftp\n",
                "hosts": "127.0.0.1 localhost\n192.168.1.40 legacy-ftp.local\n",
                "vsftpd.conf": (
                    "listen=YES\n"
                    "anonymous_enable=YES\n"
                    "local_enable=YES\n"
                    "write_enable=YES\n"
                    "xferlog_enable=YES\n"
                ),
                "nginx": {
                    "nginx.conf": (
                        "server {\n"
                        "    listen 443 ssl;\n"
                        "    server_name legacy-ftp.local;\n"
                        "    ssl_certificate /etc/ssl/certs/legacy.crt;\n"
                        "    ssl_certificate_key /etc/ssl/private/legacy.key;\n"
                        "}\n"
                    ),
                },
            },
            "home": {
                "ops": {
                    "notes.txt": "Legacy box running vsftpd (21), telnetd (23), nginx HTTPS (443).\n",
                }
            },
        },
    },
}

COMMON_PORTS_TCP = [
    21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143,
    389, 443, 445, 1433, 2222, 3306, 3389, 5432, 8080, 8443,
]
COMMON_PORTS_UDP = [53, 67, 68, 69, 123, 161, 162, 500, 514]
PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
    88: "kerberos-sec", 110: "pop3", 123: "ntp", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "microsoft-ds",
    1433: "ms-sql-s", 2222: "EtherNetIP-1", 3306: "mysql", 3389: "ms-wbt-server",
    5432: "postgresql", 8080: "http-proxy", 8443: "https-alt",
}


def resolve_host_token(token):
    if not token:
        return None
    if token in TARGETS:
        return token
    low = token.lower()
    for ip, info in TARGETS.items():
        if info["hostname"].lower() == low or info["short_host"].lower() == low:
            return ip
    return None


def get_port_state(ip, port, proto="tcp"):
    if ip not in TARGETS:
        return "unreachable", None
    host = TARGETS[ip]
    pinfo = host["ports"].get(port)
    if pinfo and pinfo["proto"] == proto:
        return pinfo["state"], pinfo
    return host.get("default_closed_state", "closed"), None


def build_local_fs_tree():
    hosts_lines = [
        "127.0.0.1\tlocalhost",
        f"{ATTACKER_IP}\tkali",
    ]
    for ip in sorted(TARGETS.keys()):
        hosts_lines.append(f"{ip}\t{TARGETS[ip]['hostname']}")

    creds_text = (
        "# Lab Practice Service Credentials\n"
        "192.168.1.10  ssh (22)        webadmin : web123\n"
        "192.168.1.10  http/https      80, 443  (no auth)\n"
        "192.168.1.20  smb (445)       Public (-N) | IT-Docs (-U smbuser / smb123)\n"
        "192.168.1.20  snmp (161/udp)  community: public\n"
        "192.168.1.30  ssh (2222)      dbadmin  : db123    (ICMP blocked, use nmap -Pn)\n"
        "192.168.1.30  psql (5432)     pgadmin  : pg123    (db: lab_db)\n"
        "192.168.1.40  ftp (21)        anonymous (any pass) | ops : ops123\n"
        "192.168.1.40  telnet (23)     ops      : ops123\n"
        "192.168.1.40  https (443)     expired SSL cert (use curl -k)\n"
    )

    return {
        "etc": {
            "hosts": "\n".join(hosts_lines) + "\n",
            "hostname": "kali\n",
            "os-release": (
                'PRETTY_NAME="Kali GNU/Linux Rolling"\n'
                'NAME="Kali GNU/Linux"\n'
                'ID=kali\n'
            ),
        },
        "root": {
            "targets.txt": "\n".join(sorted(TARGETS.keys())) + "\n",
            "credentials.txt": creds_text,
            "sample.txt": "test upload file from kali\n",
        },
        "tmp": {},
    }


def clone_host_fs(ip):
    return copy.deepcopy(TARGETS[ip].get("fs", {}))
