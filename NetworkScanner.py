#!/usr/bin/env python3
"""
==============================================================
  Advanced Port Scanner — CTF & Real-World Edition
  Features:
    - Fast concurrent scanning (ThreadPoolExecutor)
    - TCP + UDP scanning
    - Service version / banner detection
    - Banner-based vuln matching (catches non-standard ports)
    - OS fingerprinting (TTL-based)
    - CVE + exploit suggestions
    - Risk scoring
    - Progress bar
    - Save report to file
    - Ping sweep / host discovery
    - Common CTF port list
    - Color-coded terminal output
==============================================================
"""

import socket
import threading
import struct
import sys
import os
import time
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# ──────────────────────────────────────────────
#  COLOR HELPERS
# ──────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    GREEN   = "\033[92m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"

def c(color, text):
    return f"{color}{text}{C.RESET}"

# ──────────────────────────────────────────────
#  PORT / SERVICE DATABASE
# ──────────────────────────────────────────────
SERVICE_MAP = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    69: "TFTP", 79: "Finger", 80: "HTTP", 88: "Kerberos",
    110: "POP3", 111: "RPCBind", 119: "NNTP", 123: "NTP",
    135: "MSRPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 162: "SNMP-Trap", 179: "BGP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    500: "IKE/IPSec", 512: "rexec", 513: "rlogin", 514: "RSH/Syslog",
    515: "LPD", 587: "SMTP-Sub", 631: "IPP/CUPS", 636: "LDAPS",
    873: "Rsync", 902: "VMware", 989: "FTPS", 990: "FTPS",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 2049: "NFS",
    2121: "FTP-Alt", 2222: "SSH-Alt", 2375: "Docker",
    2376: "Docker-TLS", 3000: "Dev-HTTP", 3306: "MySQL",
    3389: "RDP", 4444: "Metasploit", 4445: "Metasploit",
    5000: "Flask/Dev", 5432: "PostgreSQL", 5555: "ADB/Android",
    5601: "Kibana", 5900: "VNC", 5901: "VNC-1", 6379: "Redis",
    6443: "Kubernetes", 7001: "WebLogic", 7474: "Neo4j",
    8000: "HTTP-Dev", 8080: "HTTP-Proxy", 8081: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "Jupyter", 9000: "PHP-FPM",
    9090: "Prometheus", 9200: "Elasticsearch", 9300: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB", 27018: "MongoDB",
    28017: "MongoDB-Web", 50000: "DB2", 50070: "Hadoop",
    111: "RPCBind", 512: "exec", 161: "SNMP",
}

# CTF-specific common ports (HTB / TryHackMe / PicoCTF patterns)
CTF_PORTS = [
    21, 22, 23, 25, 53, 79, 80, 88, 110, 111, 119,
    135, 139, 143, 161, 389, 443, 445, 512, 513, 514,
    873, 1080, 1433, 2049, 2121, 2222, 3000, 3306, 3389,
    4444, 4445, 5000, 5432, 5555, 5900, 6379, 7001, 7474,
    8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 11211,
    27017, 50000, 50070,
]

# ──────────────────────────────────────────────
#  VULNERABILITY DATABASE
# ──────────────────────────────────────────────
VULN_DB = {
    "FTP": {
        "risk": "HIGH",
        "vulns": [
            "Anonymous login may be enabled — try user: anonymous / password: anonymous",
            "Credentials transmitted in plaintext — vulnerable to network sniffing",
            "CVE-2011-2523: vsftpd 2.3.4 backdoor — shell on port 6200",
            "FTP bounce attack may allow port scanning through the server",
            "Brute-forceable with no lockout on many configs",
        ],
        "tools": [
            "ftp <target>  (try anonymous login)",
            "hydra -l anonymous -P wordlist.txt ftp://<target>",
            "nmap --script ftp-anon,ftp-bounce,ftp-vsftpd-backdoor -p 21 <target>",
            "msf > use exploit/unix/ftp/vsftpd_234_backdoor",
        ],
        "ctf_tip": "Always try anonymous:anonymous first. Check for readable/writable dirs.",
    },
    "SSH": {
        "risk": "MEDIUM",
        "vulns": [
            "Brute force on weak/default credentials",
            "CVE-2023-38408: OpenSSH < 9.3p2 agent forwarding RCE",
            "CVE-2018-15473: OpenSSH user enumeration (versions < 7.7)",
            "Private key exposure if .ssh/ directory is misconfigured",
            "Old versions may support weak ciphers (arcfour, DES)",
        ],
        "tools": [
            "hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://<target>",
            "ssh-audit <target>  (check ciphers and version)",
            "msf > use auxiliary/scanner/ssh/ssh_login",
            "ssh -i found_key user@<target>",
        ],
        "ctf_tip": "Look for private keys in web directories, /backup, git repos. Try id_rsa.",
    },
    "Telnet": {
        "risk": "CRITICAL",
        "vulns": [
            "Everything sent in PLAINTEXT — credentials, commands, all traffic",
            "No encryption — trivially MITMed on local networks",
            "CVE-1999-0619: Telnet daemon buffer overflow",
            "Often has weak/default credentials",
        ],
        "tools": [
            "telnet <target> 23",
            "hydra -l admin -P wordlist.txt telnet://<target>",
            "wireshark (capture and read credentials directly)",
        ],
        "ctf_tip": "Just connect and try admin:admin, root:root, guest:guest.",
    },
    "SMTP": {
        "risk": "HIGH",
        "vulns": [
            "VRFY/EXPN commands enumerate valid usernames",
            "Open relay allows sending spam through the server",
            "CVE-2020-7247: OpenSMTPD < 6.6.2 RCE",
            "CVE-2014-4021: Exim heap overflow",
        ],
        "tools": [
            "nc <target> 25  (then: VRFY root, EXPN users)",
            "smtp-user-enum -M VRFY -U users.txt -t <target>",
            "msf > use auxiliary/scanner/smtp/smtp_enum",
            "sendmail / swaks (test open relay)",
        ],
        "ctf_tip": "Enumerate users with VRFY. Check for sendmail or exim version in banner.",
    },
    "DNS": {
        "risk": "MEDIUM",
        "vulns": [
            "Zone transfer (AXFR) may leak full DNS records",
            "Open resolver usable in DNS amplification DDoS",
            "DNS cache poisoning (Kaminsky attack)",
            "Subdomain enumeration via brute force",
        ],
        "tools": [
            "dig axfr @<target> <domain>",
            "dnsrecon -d <domain> -t axfr",
            "fierce --domain <domain>",
            "gobuster dns -d <domain> -w wordlist.txt",
        ],
        "ctf_tip": "Always try zone transfer. Add discovered subdomains to /etc/hosts.",
    },
    "HTTP": {
        "risk": "MEDIUM",
        "vulns": [
            "Web app vulnerabilities: SQLi, XSS, LFI, RFI, SSRF, IDOR",
            "Directory traversal to sensitive files",
            "Exposed admin panels with default credentials",
            "Outdated CMS (WordPress, Drupal, Joomla) with known CVEs",
            "Sensitive files: .git/, robots.txt, .env, backup.zip, phpinfo.php",
        ],
        "tools": [
            "nikto -h http://<target>",
            "gobuster dir -u http://<target> -w /usr/share/wordlists/dirb/common.txt",
            "sqlmap -u 'http://<target>/page?id=1' --dbs",
            "wpscan --url http://<target>  (WordPress)",
            "curl http://<target>/robots.txt",
            "curl http://<target>/.git/HEAD",
        ],
        "ctf_tip": "Check robots.txt, source code comments, /admin, /.git, /backup. Fuzz everything.",
    },
    "HTTPS": {
        "risk": "MEDIUM",
        "vulns": [
            "CVE-2014-0160: Heartbleed — read 64KB of server memory per request",
            "CVE-2014-3566: POODLE — SSLv3 padding oracle",
            "CVE-2016-2107: BEAST — CBC cipher attack on TLS 1.0",
            "Weak cipher suites, expired/self-signed certs",
            "Same web app vulns as HTTP",
        ],
        "tools": [
            "testssl.sh <target>",
            "sslscan <target>",
            "nikto -h https://<target>",
            "msf > use auxiliary/scanner/ssl/openssl_heartbleed",
        ],
        "ctf_tip": "Check SSL cert for domain names (Subject Alternative Names). Run testssl.sh.",
    },
    "SMB": {
        "risk": "CRITICAL",
        "vulns": [
            "CVE-2017-0144: EternalBlue — unauthenticated RCE (WannaCry, NotPetya)",
            "CVE-2020-0796: SMBGhost — RCE on Windows 10 v1903/1909",
            "CVE-2021-44142: Samba out-of-bounds heap RCE",
            "Null session enumeration of users, shares, policies",
            "Pass-the-hash and relay attacks",
        ],
        "tools": [
            "smbclient -L //<target> -N  (list shares, no password)",
            "smbclient //<target>/share -N",
            "enum4linux -a <target>",
            "crackmapexec smb <target>",
            "msf > use exploit/windows/smb/ms17_010_eternalblue",
            "impacket-psexec admin:pass@<target>",
        ],
        "ctf_tip": "Always list shares with smbclient -L. Try null auth. Download everything readable.",
    },
    "NetBIOS": {
        "risk": "HIGH",
        "vulns": [
            "Name enumeration reveals hostnames and workgroup",
            "NULL sessions may allow user/share enumeration",
            "Relay attacks on older Windows systems",
        ],
        "tools": [
            "nbtscan <target>",
            "enum4linux <target>",
            "nmblookup -A <target>",
        ],
        "ctf_tip": "Run enum4linux first — it pulls users, groups, shares, policies all at once.",
    },
    "IMAP": {
        "risk": "HIGH",
        "vulns": [
            "Plaintext credentials on non-SSL IMAP",
            "CVE-2021-38646: Dovecot IMAP buffer overflow",
            "Brute force email account credentials",
        ],
        "tools": [
            "nc <target> 143  (then: a1 LOGIN user pass)",
            "hydra -l user -P wordlist.txt imap://<target>",
            "curl --user user:pass imap://<target>/INBOX",
        ],
        "ctf_tip": "Read emails — CTF flags are sometimes hidden in mailboxes.",
    },
    "POP3": {
        "risk": "HIGH",
        "vulns": [
            "Plaintext credentials transmitted over network",
            "Brute force with no lockout on many configs",
        ],
        "tools": [
            "nc <target> 110  (then: USER admin, PASS password)",
            "hydra -l admin -P wordlist.txt pop3://<target>",
        ],
        "ctf_tip": "Try: nc target 110 → USER user → PASS pass → LIST → RETR 1",
    },
    "SNMP": {
        "risk": "HIGH",
        "vulns": [
            "Default community string 'public' leaks system information",
            "Leaks: hostname, interfaces, running processes, installed software",
            "SNMPv1/v2 has no authentication or encryption",
            "Can reconfigure network devices if write community is known",
        ],
        "tools": [
            "snmpwalk -v2c -c public <target>",
            "onesixtyone -c community.txt <target>  (brute force community)",
            "snmp-check <target>",
            "msf > use auxiliary/scanner/snmp/snmp_enum",
        ],
        "ctf_tip": "Try 'public', 'private', 'manager' as community strings. Dumps a lot of info.",
    },
    "LDAP": {
        "risk": "HIGH",
        "vulns": [
            "Anonymous bind may expose full directory listing",
            "User enumeration and password policy extraction",
            "Credentials in plaintext (non-LDAPS)",
            "LDAP injection in web apps",
        ],
        "tools": [
            "ldapsearch -x -h <target> -b 'dc=domain,dc=com'",
            "enum4linux -a <target>",
            "msf > use auxiliary/gather/ldap_query",
        ],
        "ctf_tip": "Try anonymous bind first. Dump everything with ldapsearch -x.",
    },
    "MySQL": {
        "risk": "CRITICAL",
        "vulns": [
            "Database directly exposed to internet — severe misconfiguration",
            "CVE-2012-2122: Authentication bypass via timing attack",
            "Default root account with empty/weak password",
            "UDF (User Defined Function) injection for OS command execution",
            "CVE-2016-6662: MySQL config file overwrite → RCE",
        ],
        "tools": [
            "mysql -h <target> -u root -p",
            "hydra -l root -P wordlist.txt mysql://<target>",
            "msf > use auxiliary/scanner/mysql/mysql_login",
            "msf > use exploit/multi/mysql/mysql_udf_payload",
            "sqlmap --dbms=mysql -u 'http://<target>/?id=1'",
        ],
        "ctf_tip": "Try root with no password. Once in: SHOW DATABASES; SELECT * FROM users;",
    },
    "RDP": {
        "risk": "CRITICAL",
        "vulns": [
            "CVE-2019-0708: BlueKeep — unauthenticated pre-auth RCE, wormable",
            "CVE-2019-1182: DejaBlue — same class as BlueKeep",
            "CVE-2012-0002: MS12-020 — DoS / potential RCE",
            "Brute force Windows credentials",
            "Credential harvesting via RDP session hijacking",
        ],
        "tools": [
            "xfreerdp /u:administrator /p:password /v:<target>",
            "hydra -l administrator -P wordlist.txt rdp://<target>",
            "msf > use exploit/windows/rdp/cve_2019_0708_bluekeep_rce",
            "crowbar -b rdp -s <target>/32 -u admin -C wordlist.txt",
        ],
        "ctf_tip": "Try common creds: admin:admin, administrator:password. BlueKeep on unpatched Win7/2008.",
    },
    "PostgreSQL": {
        "risk": "CRITICAL",
        "vulns": [
            "CVE-2019-9193: COPY TO/FROM PROGRAM allows OS command execution (superuser)",
            "Default postgres user may have weak/empty password",
            "Database exposed directly to internet",
        ],
        "tools": [
            "psql -h <target> -U postgres",
            "hydra -l postgres -P wordlist.txt postgres://<target>",
            "msf > use exploit/multi/postgres/postgres_copy_from_program_cmd_exec",
        ],
        "ctf_tip": "Once in as superuser: COPY (SELECT '') TO PROGRAM 'id' — RCE!",
    },
    "Redis": {
        "risk": "CRITICAL",
        "vulns": [
            "No authentication by default on many installations",
            "Write SSH authorized_keys → gain SSH access",
            "Write cron job → RCE as root",
            "CVE-2022-0543: Lua sandbox escape → RCE",
            "Full read/write access to all stored data",
        ],
        "tools": [
            "redis-cli -h <target>",
            "redis-cli -h <target> INFO  (get version/config)",
            "redis-cli -h <target> CONFIG GET dir",
            "msf > use auxiliary/scanner/redis/redis_server",
        ],
        "ctf_tip": "redis-cli -h target → CONFIG SET dir /root/.ssh → CONFIG SET dbfilename authorized_keys → SET x '\\nssh-rsa YOURKEY\\n' → SAVE",
    },
    "VNC": {
        "risk": "HIGH",
        "vulns": [
            "Often runs with no password or weak 4-digit PIN",
            "CVE-2006-2369: RealVNC authentication bypass",
            "CVE-2019-15681: LibVNCServer memory disclosure",
            "Full graphical desktop access if exploited",
        ],
        "tools": [
            "vncviewer <target>:5900",
            "hydra -P wordlist.txt vnc://<target>",
            "msf > use auxiliary/scanner/vnc/vnc_none_auth",
            "msf > use auxiliary/scanner/vnc/vnc_login",
        ],
        "ctf_tip": "Try empty password first, then 'password', 'admin'. Some CTFs leave VNC wide open.",
    },
    "MongoDB": {
        "risk": "CRITICAL",
        "vulns": [
            "No authentication by default on older installations",
            "Full database read/write without credentials",
            "Billions of records leaked publicly via exposed MongoDB",
        ],
        "tools": [
            "mongo <target>:27017  (direct connection, no creds)",
            "mongodump --host <target>",
            "msf > use auxiliary/gather/mongodb_js_inject_collection_enum",
        ],
        "ctf_tip": "mongo target → show dbs → use db → show collections → db.collection.find()",
    },
    "Elasticsearch": {
        "risk": "CRITICAL",
        "vulns": [
            "No authentication by default",
            "Full read/write to all indices",
            "CVE-2014-3120 / CVE-2015-1427: Groovy sandbox escape → RCE",
            "Sensitive data commonly stored (PII, logs, credentials)",
        ],
        "tools": [
            "curl http://<target>:9200/",
            "curl http://<target>:9200/_cat/indices",
            "curl http://<target>:9200/_search?size=100",
            "curl http://<target>:9200/_cluster/settings",
        ],
        "ctf_tip": "curl target:9200/_cat/indices then curl target:9200/indexname/_search — look for flags/credentials.",
    },
    "MSSQL": {
        "risk": "CRITICAL",
        "vulns": [
            "xp_cmdshell stored procedure enables OS command execution",
            "Default sa account with weak/empty password",
            "CVE-2020-0618: SSRS RCE",
            "Linked server abuse for lateral movement",
        ],
        "tools": [
            "impacket-mssqlclient sa:password@<target>",
            "hydra -l sa -P wordlist.txt mssql://<target>",
            "msf > use exploit/windows/mssql/mssql_payload",
            "sqsh -S <target> -U sa -P password",
        ],
        "ctf_tip": "Enable xp_cmdshell: EXEC sp_configure 'xp_cmdshell',1; → EXEC xp_cmdshell 'whoami'",
    },
    "Docker": {
        "risk": "CRITICAL",
        "vulns": [
            "Unauthenticated Docker API allows full container/host control",
            "Deploy privileged container → mount host filesystem → escape to host",
            "Read all container logs, envvars (credentials), filesystem",
        ],
        "tools": [
            "curl http://<target>:2375/v1.41/containers/json",
            "docker -H tcp://<target>:2375 ps",
            "docker -H tcp://<target>:2375 run -v /:/host -it alpine chroot /host sh",
        ],
        "ctf_tip": "Mount / into a container and you own the host. Super common CTF privesc.",
    },
    "Kubernetes": {
        "risk": "CRITICAL",
        "vulns": [
            "Unauthenticated API access allows cluster takeover",
            "Create privileged pods to escape to host",
            "Service account token theft",
        ],
        "tools": [
            "curl https://<target>:6443/api",
            "kubectl --server=https://<target>:6443 get pods",
        ],
        "ctf_tip": "Check /var/run/secrets/kubernetes.io/serviceaccount/token inside pods.",
    },
    "WebLogic": {
        "risk": "CRITICAL",
        "vulns": [
            "CVE-2019-2725: Deserialization RCE (unauthenticated)",
            "CVE-2020-14882: Authentication bypass + RCE",
            "Default credentials: weblogic:weblogic1, weblogic:welcome1",
        ],
        "tools": [
            "msf > use exploit/multi/misc/weblogic_deserialize_asyncresponseservice",
        ],
        "ctf_tip": "Try CVE-2020-14882 path traversal to bypass auth first.",
    },
    "Kibana": {
        "risk": "HIGH",
        "vulns": [
            "CVE-2019-7609: Timelion RCE via prototype pollution",
            "Access to all Elasticsearch data through UI",
            "Default no authentication",
        ],
        "tools": [
            "curl http://<target>:5601/api/status",
            "msf > use exploit/multi/elasticsearch/kibana_timelion_prototype_pollution",
        ],
        "ctf_tip": "Browse to :5601 — if no login, access all data. Try CVE-2019-7609 for RCE.",
    },
    "Jupyter": {
        "risk": "CRITICAL",
        "vulns": [
            "Often runs with no token/password authentication",
            "Full Python code execution on the server",
            "Direct OS access via terminal or subprocess",
        ],
        "tools": [
            "curl http://<target>:8888  (check for /tree without auth)",
        ],
        "ctf_tip": "Open Jupyter → New Notebook → import os; os.system('id') — instant RCE!",
    },
    "MSRPC": {
        "risk": "HIGH",
        "vulns": [
            "CVE-2003-0352: MS03-026 DCOM RPC buffer overflow (Blaster worm)",
            "Endpoint mapper reveals running RPC services",
            "Often pivoted through in AD environments",
        ],
        "tools": [
            "rpcclient -U '' <target>  (null session)",
            "impacket-rpcdump <target>",
            "msf > use exploit/windows/dcerpc/ms03_026_dcom",
        ],
        "ctf_tip": "rpcclient null session: enumdomusers, enumdomgroups, queryuser.",
    },
    "RPCBind": {
        "risk": "HIGH",
        "vulns": [
            "Reveals NFS exports and RPC service details",
            "May expose NFS mounts without auth",
        ],
        "tools": [
            "rpcinfo -p <target>",
            "showmount -e <target>",
        ],
        "ctf_tip": "rpcinfo -p target → showmount -e target → mount if NFS found.",
    },
    "NFS": {
        "risk": "HIGH",
        "vulns": [
            "Shares may be mounted without authentication",
            "Misconfigured exports give full filesystem read/write",
            "UID spoofing to access restricted files",
        ],
        "tools": [
            "showmount -e <target>",
            "mount -t nfs <target>:/ /mnt/nfs",
            "nmap --script nfs-ls,nfs-showmount <target>",
        ],
        "ctf_tip": "Mount the share, check /home and /root. Try adding user with matching UID to read restricted files.",
    },
    "Rsync": {
        "risk": "HIGH",
        "vulns": [
            "May allow unauthenticated listing and download of files",
            "Can upload files if writable (backdoor SSH keys, webshells)",
        ],
        "tools": [
            "rsync rsync://<target>/  (list modules)",
            "rsync rsync://<target>/module/  (list files)",
            "rsync rsync://<target>/module /local/copy -av",
        ],
        "ctf_tip": "rsync rsync://target/ → list modules → rsync rsync://target/module/ — download everything.",
    },
    "Memcached": {
        "risk": "HIGH",
        "vulns": [
            "No authentication by default",
            "Read any cached data (session tokens, credentials)",
            "Used in DDoS amplification attacks (amplification factor 50000x)",
        ],
        "tools": [
            "nc <target> 11211  (then: stats, stats items, stats cachedump 1 100)",
        ],
        "ctf_tip": "nc target 11211 → stats cachedump 1 100 → get <key> — read all cached items.",
    },
    "Kerberos": {
        "risk": "HIGH",
        "vulns": [
            "AS-REP Roasting: crack hashes of accounts with pre-auth disabled",
            "Kerberoasting: crack TGS tickets for service accounts",
            "Pass-the-ticket attacks",
            "Golden/Silver ticket attacks if krbtgt hash is known",
        ],
        "tools": [
            "impacket-GetNPUsers domain/ -usersfile users.txt -no-pass",
            "impacket-GetUserSPNs domain/user:pass -request",
            "hashcat -m 18200 hash.txt wordlist.txt  (AS-REP)",
            "hashcat -m 13100 hash.txt wordlist.txt  (Kerberoast)",
        ],
        "ctf_tip": "AS-REP Roast with a user list first. Kerberoast if you have domain creds.",
    },
    "SOCKS": {
        "risk": "HIGH",
        "vulns": [
            "Open SOCKS proxy allows traffic tunneling through target",
            "Can be used to access internal network resources",
        ],
        "tools": [
            "curl --proxy socks5://<target>:1080 http://internal-host/",
            "proxychains nmap <internal-target>",
        ],
        "ctf_tip": "Use with proxychains to pivot into internal network.",
    },
    "ADB/Android": {
        "risk": "CRITICAL",
        "vulns": [
            "ADB over TCP allows full Android device control without auth",
            "Read files, install apps, run shell commands",
        ],
        "tools": [
            "adb connect <target>:5555",
            "adb -s <target>:5555 shell",
        ],
        "ctf_tip": "adb connect target:5555 → adb shell → su — full root on many Android devices.",
    },
    "Metasploit": {
        "risk": "CRITICAL",
        "vulns": [
            "Meterpreter/shell listener running — active compromise already in progress",
            "Unprotected msfd/msfapi may allow attacker pivoting",
        ],
        "tools": [
            "nc <target> 4444",
            "msf > handler -H 0.0.0.0 -P 4444 -p windows/meterpreter/reverse_tcp",
        ],
        "ctf_tip": "Port 4444 open = likely intentional listener. nc target 4444 and see what happens.",
    },
    "HTTP-Dev": {
        "risk": "MEDIUM",
        "vulns": [
            "Development server — often less hardened than production",
            "May expose debug endpoints, stack traces, source code",
            "Same web app vulnerabilities as HTTP",
        ],
        "tools": [
            "curl http://<target>:3000",
            "gobuster dir -u http://<target>:3000 -w wordlist.txt",
        ],
        "ctf_tip": "Dev servers often have /debug, /console, /_debug. Check for framework-specific endpoints.",
    },
    "Flask/Dev": {
        "risk": "HIGH",
        "vulns": [
            "Flask debug mode exposes interactive Python console (RCE!)",
            "Werkzeug debugger PIN can sometimes be calculated",
            "SSTI (Server Side Template Injection) common in Flask apps",
        ],
        "tools": [
            "curl http://<target>:5000",
            "curl http://<target>:5000/console  (Werkzeug debugger)",
        ],
        "ctf_tip": "If Werkzeug debugger is on: visit /console — Python shell in browser. SSTI: {{7*7}} in inputs.",
    },
    "Hadoop": {
        "risk": "HIGH",
        "vulns": [
            "No authentication on web UI by default",
            "Execute arbitrary MapReduce jobs",
            "Access to HDFS filesystem data",
        ],
        "tools": [
            "curl http://<target>:50070",
            "curl http://<target>:50070/jmx",
        ],
        "ctf_tip": "Browse :50070 web UI, check /webhdfs/v1/?op=LISTSTATUS for filesystem access.",
    },
    "Default": {
        "risk": "LOW",
        "vulns": [
            "Service running on non-standard port — may be intentionally hidden",
            "Banner grab to identify actual service",
            "Manual investigation required",
        ],
        "tools": [
            "nc <target> <port>  (manual banner grab)",
            "nmap -sV -p <port> <target>  (version detection)",
            "curl http://<target>:<port>  (try HTTP)",
        ],
        "ctf_tip": "Non-standard ports are common in CTFs. Always nc and curl them. Check for custom services.",
    },
}

# ──────────────────────────────────────────────
#  OS FINGERPRINTING (TTL-BASED)
# ──────────────────────────────────────────────
def guess_os(ttl):
    """Rough OS guess based on TTL value from ping."""
    if ttl is None:
        return "Unknown"
    if ttl <= 64:
        return "Linux / Unix / Android"
    elif ttl <= 128:
        return "Windows"
    elif ttl <= 255:
        return "Cisco / Network Device"
    return "Unknown"

def get_ttl(host):
    """Get TTL via ICMP ping (Unix only). Returns None if fails."""
    try:
        import subprocess
        if sys.platform == "win32":
            result = subprocess.run(
                ["ping", "-n", "1", host],
                capture_output=True, text=True, timeout=3
            )
            for line in result.stdout.split("\n"):
                if "TTL=" in line.upper():
                    ttl = int(line.upper().split("TTL=")[1].split()[0])
                    return ttl
        else:
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "2", host],
                capture_output=True, text=True, timeout=3
            )
            for line in result.stdout.split("\n"):
                if "ttl=" in line.lower():
                    ttl = int(line.lower().split("ttl=")[1].split()[0])
                    return ttl
    except Exception:
        pass
    return None

# ──────────────────────────────────────────────
#  BANNER GRABBING
# ──────────────────────────────────────────────
HTTP_PROBES = [
    b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    b"GET / HTTP/1.0\r\n\r\n",
]

def grab_banner(host, port, timeout=2):
    """Try multiple probes to get a service banner."""
    # Generic TCP banner grab
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.send(b"\r\n")
        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        if banner:
            return banner
    except Exception:
        pass

    # HTTP probe
    for probe in HTTP_PROBES:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((host, port))
            s.send(probe)
            banner = s.recv(2048).decode(errors="ignore").strip()
            s.close()
            if banner:
                return banner[:300]
        except Exception:
            pass

    return ""

# ──────────────────────────────────────────────
#  SERVICE DETECTION FROM BANNER
# ──────────────────────────────────────────────
BANNER_SIGNATURES = [
    ("SSH",          ["ssh", "openssh"]),
    ("FTP",          ["ftp", "vsftpd", "proftpd", "filezilla", "pure-ftpd"]),
    ("SMTP",         ["smtp", "postfix", "sendmail", "exim", "esmtp"]),
    ("POP3",         ["pop3", "+ok"]),
    ("IMAP",         ["imap", "dovecot"]),
    ("HTTP",         ["http/", "html", "apache", "nginx", "iis", "lighttpd"]),
    ("MySQL",        ["mysql", "mariadb"]),
    ("Redis",        ["+pong", "redis"]),
    ("MongoDB",      ["mongodb", "ismaster"]),
    ("SMB",          ["smb", "samba", "workgroup"]),
    ("Telnet",       ["telnet", "login:", "username:"]),
    ("VNC",          ["rfb", "vnc"]),
    ("MSSQL",        ["microsoft sql server", "mssql"]),
    ("PostgreSQL",   ["postgresql"]),
    ("Elasticsearch",["elasticsearch", "\"cluster_name\""]),
    ("Memcached",    ["memcached", "version"]),
    ("Docker",       ["docker", "moby"]),
    ("Jupyter",      ["jupyter", "ipython"]),
    ("WebLogic",     ["weblogic"]),
    ("Kibana",       ["kibana"]),
    ("SNMP",         ["snmp"]),
    ("LDAP",         ["ldap", "ldapv3"]),
    ("Rsync",        ["rsync"]),
    ("Kerberos",     ["kerberos", "krb5"]),
    ("NFS",          ["nfs", "nfsd"]),
]

def detect_service_from_banner(banner):
    """Match banner text against known signatures."""
    b = banner.lower()
    for service, sigs in BANNER_SIGNATURES:
        if any(sig in b for sig in sigs):
            return service
    return None

# ──────────────────────────────────────────────
#  UDP SCAN
# ──────────────────────────────────────────────
UDP_PORTS = {
    53:  "DNS",
    67:  "DHCP",
    68:  "DHCP",
    69:  "TFTP",
    123: "NTP",
    137: "NetBIOS",
    138: "NetBIOS",
    161: "SNMP",
    162: "SNMP-Trap",
    500: "IKE/IPSec",
    514: "Syslog",
    1194: "OpenVPN",
}

UDP_PROBES = {
    53:  b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x06google\x03com\x00\x00\x01\x00\x01",
    161: b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x01\x00\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x43\x00\x00\x00\x00\x00\x00\x00\x05\x00",
}

def scan_udp_port(host, port, timeout=2):
    """Send UDP probe and listen for response."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        probe = UDP_PROBES.get(port, b"\x00")
        s.sendto(probe, (host, port))
        data, _ = s.recvfrom(1024)
        s.close()
        return True, data[:50].decode(errors="ignore")
    except socket.timeout:
        # Timeout = possibly open (no ICMP unreachable received)
        return "open|filtered", ""
    except ConnectionRefusedError:
        return False, ""
    except Exception:
        return False, ""

# ──────────────────────────────────────────────
#  TCP SCAN (CORE)
# ──────────────────────────────────────────────
def scan_tcp_port(host, port, timeout=1, do_banner=True):
    """Attempt TCP connection. Returns (is_open, banner, service)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        if result == 0:
            banner = grab_banner(host, port) if do_banner else ""
            service_from_banner = detect_service_from_banner(banner)
            service = service_from_banner or SERVICE_MAP.get(port, "Unknown")
            s.close()
            return True, banner, service
        s.close()
        return False, "", ""
    except (socket.error, OSError):
        return False, "", ""

# ──────────────────────────────────────────────
#  PROGRESS BAR
# ──────────────────────────────────────────────
class Progress:
    def __init__(self, total):
        self.total = total
        self.current = 0
        self.lock = threading.Lock()
        self.start_time = time.time()

    def update(self):
        with self.lock:
            self.current += 1
            pct = (self.current / self.total) * 100
            elapsed = time.time() - self.start_time
            rate = self.current / elapsed if elapsed > 0 else 0
            remaining = (self.total - self.current) / rate if rate > 0 else 0
            bar_len = 30
            filled = int(bar_len * self.current / self.total)
            bar = "█" * filled + "░" * (bar_len - filled)
            sys.stdout.write(
                f"\r  [{bar}] {pct:5.1f}% | {self.current}/{self.total} | "
                f"{rate:.0f} ports/s | ETA: {remaining:.0f}s  "
            )
            sys.stdout.flush()
            if self.current == self.total:
                print()

# ──────────────────────────────────────────────
#  VULN LOOKUP
# ──────────────────────────────────────────────
def get_vuln_info(service, port):
    """Return vulnerability info by service name, with port-specific overrides."""
    # Direct service name match
    if service in VULN_DB:
        return VULN_DB[service]
    # Partial match
    for key in VULN_DB:
        if key.lower() in service.lower() or service.lower() in key.lower():
            return VULN_DB[key]
    # Port-based fallback labels
    port_service_overrides = {
        445: "SMB", 139: "NetBIOS", 135: "MSRPC", 111: "RPCBind",
        2049: "NFS", 2375: "Docker", 2376: "Docker",
        4444: "Metasploit", 4445: "Metasploit",
        5555: "ADB/Android", 6443: "Kubernetes",
        7001: "WebLogic", 7474: "Neo4j",
        8888: "Jupyter", 9000: "Flask/Dev",
        50070: "Hadoop",
    }
    if port in port_service_overrides:
        key = port_service_overrides[port]
        if key in VULN_DB:
            return VULN_DB[key]
    return VULN_DB["Default"]

RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
RISK_COLOR  = {
    "CRITICAL": C.RED,
    "HIGH":     C.YELLOW,
    "MEDIUM":   C.BLUE,
    "LOW":      C.GREEN,
}

# ──────────────────────────────────────────────
#  REPORT GENERATION
# ──────────────────────────────────────────────
def print_vuln_report(open_tcp, open_udp, report_lines):
    header = f"\n{'='*65}\n{'  VULNERABILITY & EXPLOIT REPORT':^65}\n{'='*65}"
    print(header)
    report_lines.append(header)

    if not open_tcp and not open_udp:
        msg = "\n  No open ports to analyze."
        print(msg); report_lines.append(msg)
        return

    # Sort by risk level
    sorted_tcp = sorted(open_tcp, key=lambda x: RISK_ORDER.get(
        get_vuln_info(x[2], x[0])["risk"], 9))

    for port, banner, service in sorted_tcp:
        info = get_vuln_info(service, port)
        risk = info["risk"]
        color = RISK_COLOR.get(risk, "")

        line1 = f"\n{'─'*65}"
        line2 = f"  [{risk}] Port {port}/TCP — {service}"
        print(f"{line1}\n{c(color + C.BOLD, line2)}")
        report_lines += [line1, line2]

        if banner:
            b_line = f"  Banner   : {banner[:80]}"
            print(b_line); report_lines.append(b_line)

        vuln_header = "  Vulnerabilities:"
        print(vuln_header); report_lines.append(vuln_header)
        for v in info["vulns"]:
            vline = f"    ⚠  {v}"
            print(f"  {c(C.YELLOW, '⚠')}  {v}")
            report_lines.append(vline)

        tool_header = "  Exploit / Tools:"
        print(tool_header); report_lines.append(tool_header)
        for t in info["tools"]:
            tline = f"    →  {t.replace('<target>', 'TARGET')}"
            print(f"  {c(C.CYAN, '→')}  {t.replace('<target>', 'TARGET')}")
            report_lines.append(tline)

        if "ctf_tip" in info:
            ctf_line = f"  CTF Tip  : {info['ctf_tip']}"
            print(f"  {c(C.MAGENTA, '★ CTF:')} {info['ctf_tip']}")
            report_lines.append(ctf_line)

    if open_udp:
        udp_header = f"\n{'─'*65}\n  UDP OPEN|FILTERED PORTS"
        print(udp_header); report_lines.append(udp_header)
        for port, service, response in open_udp:
            u_line = f"  {port}/UDP  {service}"
            if response:
                u_line += f"  — {response[:40]}"
            print(u_line); report_lines.append(u_line)

    footer = f"\n{'='*65}\n  ⚠  For authorized testing and educational use only.\n{'='*65}\n"
    print(footer); report_lines.append(footer)

# ──────────────────────────────────────────────
#  PING SWEEP
# ──────────────────────────────────────────────
def ping_sweep(network_prefix, max_threads=50):
    """Scan a /24 subnet for live hosts. Pass e.g. '192.168.1'."""
    print(f"\n{c(C.CYAN, '[*]')} Pinging {network_prefix}.1 – {network_prefix}.254 ...")
    live_hosts = []
    lock = threading.Lock()

    def ping_host(ip):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            result = s.connect_ex((ip, 80))
            s.close()
            if result in (0, 111, 61):  # connected or refused = alive
                with lock:
                    live_hosts.append(ip)
                    print(f"  {c(C.GREEN, '[UP]')} {ip}")
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=max_threads) as ex:
        futures = [ex.submit(ping_host, f"{network_prefix}.{i}") for i in range(1, 255)]
        for f in as_completed(futures):
            pass

    return live_hosts

# ──────────────────────────────────────────────
#  MAIN SCAN
# ──────────────────────────────────────────────
def run_scan(host, ports, do_banner=True, do_udp=False, max_threads=200):
    open_tcp = []
    open_udp = []
    lock = threading.Lock()

    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f"\n{c(C.RED, '[!]')} Could not resolve host: {host}")
        return [], []

    # TTL-based OS guess
    print(f"\n{c(C.CYAN, '[*]')} Detecting OS fingerprint via TTL...")
    ttl = get_ttl(ip)
    os_guess = guess_os(ttl)
    print(f"  TTL: {ttl}  →  {c(C.YELLOW, os_guess)}")

    total = len(ports)
    progress = Progress(total)
    print(f"\n{c(C.CYAN, '[*]')} Scanning {total} TCP ports with {max_threads} threads...\n")

    def tcp_worker(port):
        is_open, banner, service = scan_tcp_port(host, port, timeout=1, do_banner=do_banner)
        progress.update()
        if is_open:
            with lock:
                open_tcp.append((port, banner, service))

    with ThreadPoolExecutor(max_workers=max_threads) as ex:
        futures = [ex.submit(tcp_worker, p) for p in ports]
        for f in as_completed(futures):
            pass

    if do_udp:
        print(f"\n{c(C.CYAN, '[*]')} Scanning {len(UDP_PORTS)} common UDP ports...")
        for port, service in UDP_PORTS.items():
            result, response = scan_udp_port(host, port)
            if result:
                open_udp.append((port, service, response))
                print(f"  {c(C.YELLOW, '[UDP?]')} {port} — {service}")

    return open_tcp, open_udp

# ──────────────────────────────────────────────
#  INTERACTIVE MENU
# ──────────────────────────────────────────────
def print_banner():
    print(c(C.CYAN, r"""
 ██████╗ ██████╗ ████████╗███████╗ ██████╗ █████╗ ███╗   ██╗
 ██╔══██╗██╔══██╗╚══██╔══╝██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██████╔╝██║  ██║   ██║   ███████╗██║     ███████║██╔██╗ ██║
 ██╔═══╝ ██║  ██║   ██║   ╚════██║██║     ██╔══██║██║╚██╗██║
 ██║     ██████╔╝   ██║   ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝     ╚═════╝    ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
    """))
    print(c(C.WHITE + C.BOLD, "  Advanced Port Scanner — CTF & Real-World Edition"))
    print(c(C.YELLOW,         "  For authorized use only.\n"))

def get_port_range():
    while True:
        try:
            raw = input("  Port range (e.g. 1-1024 or just press Enter for 1-1024): ").strip()
            if not raw:
                return list(range(1, 1025))
            if "-" in raw:
                start, end = map(int, raw.split("-"))
            else:
                start = end = int(raw)
            if 1 <= start <= end <= 65535:
                return list(range(start, end + 1))
            print(c(C.RED, "  [!] Invalid range. Must be 1-65535."))
        except ValueError:
            print(c(C.RED, "  [!] Enter format like: 1-1024"))

def choose_mode():
    print(c(C.CYAN + C.BOLD, "\n  Scan modes:"))
    print("  [1] Quick CTF scan   — common CTF ports only (fast)")
    print("  [2] Standard scan    — ports 1-1024")
    print("  [3] Full scan        — all 65535 ports (slow)")
    print("  [4] Custom range     — you pick")
    print("  [5] Host discovery   — ping sweep a /24 subnet")

    while True:
        choice = input("\n  Choose [1-5]: ").strip()
        if choice == "1":
            return sorted(CTF_PORTS), "ctf"
        elif choice == "2":
            return list(range(1, 1025)), "standard"
        elif choice == "3":
            return list(range(1, 65536)), "full"
        elif choice == "4":
            return get_port_range(), "custom"
        elif choice == "5":
            return [], "sweep"
        print(c(C.RED, "  [!] Enter 1-5."))

def main():
    print_banner()

    ports, mode = choose_mode()

    if mode == "sweep":
        prefix = input("  Enter network prefix (e.g. 192.168.1): ").strip()
        live = ping_sweep(prefix)
        print(f"\n{c(C.GREEN, '[+]')} {len(live)} host(s) alive: {live}")
        cont = input("\n  Scan a specific host from results? (ip or Enter to skip): ").strip()
        if not cont:
            return
        host = cont
        ports, mode = choose_mode()
        if mode == "sweep":
            return
    else:
        host = input("  Target IP or hostname: ").strip()
        if not host:
            print(c(C.RED, "  [!] No host given."))
            return

    do_banner = input("  Banner grabbing? (Y/n): ").strip().lower() != "n"
    do_udp    = input("  Include UDP scan? (y/N): ").strip().lower() == "y"
    save_file = input("  Save report to file? (y/N): ").strip().lower() == "y"

    threads = 200 if mode in ("full", "standard") else 100

    print(f"\n{'='*65}")
    print(f"  {'Target':<12}: {c(C.WHITE + C.BOLD, host)}")
    print(f"  {'Mode':<12}: {mode} ({len(ports)} ports)")
    print(f"  {'Banners':<12}: {'yes' if do_banner else 'no'}")
    print(f"  {'UDP':<12}: {'yes' if do_udp else 'no'}")
    print(f"  {'Time':<12}: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*65}")

    open_tcp, open_udp = run_scan(host, ports, do_banner, do_udp, max_threads=threads)

    # Print summary table
    print(f"\n\n{'='*65}")
    print(f"  {'OPEN PORTS SUMMARY':^61}")
    print(f"{'='*65}")

    if not open_tcp and not open_udp:
        print(f"  {c(C.YELLOW, 'No open ports found.')}")
    else:
        print(f"  {'PORT':<8} {'PROTO':<7} {'SERVICE':<20} {'BANNER / INFO'}")
        print(f"  {'─'*60}")
        for port, banner, service in sorted(open_tcp):
            info = get_vuln_info(service, port)
            risk = info["risk"]
            color = RISK_COLOR.get(risk, "")
            banner_short = banner[:30] + "..." if len(banner) > 30 else banner
            print(f"  {c(color, str(port)):<16} {'TCP':<7} {service:<20} {banner_short}")
        for port, service, response in open_udp:
            print(f"  {c(C.YELLOW, str(port)):<16} {'UDP':<7} {service:<20} {response[:30]}")
        total_open = len(open_tcp) + len(open_udp)
        print(f"\n  {c(C.GREEN, f'[+] {total_open} open port(s) found.')}")

    # Vulnerability report
    report_lines = []
    print_vuln_report(open_tcp, open_udp, report_lines)

    # Save to file
    if save_file:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        fname = f"scan_{host.replace('.', '_')}_{ts}.txt"
        with open(fname, "w") as f:
            f.write(f"Scan Report — {host} — {datetime.now()}\n")
            f.write(f"Mode: {mode} | Ports scanned: {len(ports)}\n\n")
            f.write("OPEN PORTS:\n")
            for port, banner, service in sorted(open_tcp):
                f.write(f"  {port}/TCP  {service}  {banner[:80]}\n")
            for port, service, resp in open_udp:
                f.write(f"  {port}/UDP  {service}\n")
            f.write("\n")
            f.write("\n".join(report_lines))
        print(f"\n{c(C.GREEN, '[+]')} Report saved to {c(C.WHITE + C.BOLD, fname)}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{c(C.YELLOW, '[!]')} Scan interrupted by user.")
        sys.exit(0)