"""Generate labelled synthetic Wazuh alerts for training.

The golden set is too small to train on, so learned classifiers train on
alerts generated here. Each scenario follows the labelling guide
(``docs/labelling.md``): the label depends on context such as who the user
is, where the login came from and what the command does, not on rule level.

Values are drawn at random from synthetic pools (RFC 5737 addresses,
made-up users, ``lab-*`` hosts), so a model has to learn the context, not
memorise strings. Output is deterministic for a given seed.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from alert_triage.models import Label

A, B, N = Label.ACTIONABLE, Label.BENIGN, Label.NEEDS_CONTEXT

ADMINS = ["alice"]
SERVICE = ["deploy", "ansible", "backup"]
STAFF = ["bob", "carol", "dave", "erin", "frank"]
ATTACKER_NAMES = ["admin", "root", "test", "oracle", "ubuntu", "guest", "pi"]
WEB_USERS = ["www-data", "nginx"]
HOSTS = [f"lab-{i:02d}" for i in range(1, 10)] + ["lab-web-01", "lab-web-02", "lab-db-01"]

SSH_MITRE = {
    "id": ["T1078"],
    "tactic": ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"],
    "technique": ["Valid Accounts"],
}
SUDO_MITRE = {
    "id": ["T1548.003"],
    "tactic": ["Privilege Escalation", "Defense Evasion"],
    "technique": ["Sudo and Sudo Caching"],
}

Example = tuple[Label, str, dict[str, Any]]


class Gen:
    """Random helpers bound to one seeded RNG."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.start = datetime(2026, 11, 1, tzinfo=UTC)

    def internal_ip(self) -> str:
        return f"192.0.2.{self.rng.randint(10, 250)}"

    def external_ip(self) -> str:
        net = self.rng.choice(["198.51.100", "203.0.113"])
        return f"{net}.{self.rng.randint(1, 254)}"

    def host(self, web: bool = False) -> str:
        if web:
            return self.rng.choice(["lab-web-01", "lab-web-02"])
        return self.rng.choice(HOSTS)

    def when(self, hours: tuple[int, int] = (0, 23)) -> datetime:
        day = self.start + timedelta(days=self.rng.randint(0, 29))
        return day.replace(
            hour=self.rng.randint(*hours),
            minute=self.rng.randint(0, 59),
            second=self.rng.randint(0, 59),
        )

    def pick(self, items: list[str]) -> str:
        return self.rng.choice(items)

    def alert(
        self,
        *,
        rule_id: int,
        level: int,
        description: str,
        groups: list[str],
        host: str,
        ts: datetime,
        full_log: str,
        data: dict[str, Any] | None = None,
        mitre: dict[str, Any] | None = None,
        location: str = "/var/log/auth.log",
    ) -> dict[str, Any]:
        rule: dict[str, Any] = {
            "id": str(rule_id),
            "level": level,
            "description": description,
            "groups": groups,
        }
        if mitre:
            rule["mitre"] = mitre
        doc: dict[str, Any] = {
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
            "id": f"{int(ts.timestamp())}.{self.rng.randint(1000, 99999)}",
            "rule": rule,
            "agent": {"name": host, "ip": self.internal_ip()},
            "manager": {"name": "lab-manager"},
            "full_log": full_log,
            "location": location,
        }
        if data:
            doc["data"] = data
        return doc


def _syslog_ts(ts: datetime) -> str:
    return ts.strftime("%b %e %H:%M:%S")


def _audit(g: Gen, ts: datetime, cmd: str) -> str:
    return (
        f'type=EXECVE msg=audit({int(ts.timestamp())}.101:{g.rng.randint(100, 9999)}): cmd="{cmd}"'
    )


# --- scenarios -------------------------------------------------------------


def ssh_login(g: Gen) -> Example:
    kind = g.pick(["admin", "service", "staff"])
    user = g.pick({"admin": ADMINS, "service": SERVICE, "staff": STAFF}[kind])
    external = g.rng.random() < 0.35
    method = "publickey" if g.rng.random() < 0.8 else "password"
    ip = g.external_ip() if external else g.internal_ip()

    if external and kind == "service":
        label, why = A, "service account logged in from outside the trusted network"
    elif external:
        label, why = N, "login from an external IP; confirm travel or VPN"
    elif kind == "service" and method == "password":
        label, why = N, "service account used a password instead of its key"
    else:
        label, why = B, "login from the trusted network"

    ts, host = g.when(), g.host()
    port = g.rng.randint(30000, 65000)
    return (
        label,
        why,
        g.alert(
            rule_id=5715,
            level=3,
            description="sshd: authentication success.",
            groups=["syslog", "sshd", "authentication_success"],
            host=host,
            ts=ts,
            full_log=f"{_syslog_ts(ts)} {host} sshd[{g.rng.randint(1000, 9999)}]: "
            f"Accepted {method} for {user} from {ip} port {port} ssh2",
            data={"srcip": ip, "srcport": str(port), "dstuser": user},
            mitre=SSH_MITRE,
        ),
    )


def ssh_login_after_bruteforce(g: Gen) -> Example:
    user = g.pick(ADMINS + STAFF + SERVICE)
    ip, ts, host = g.external_ip(), g.when(), g.host()
    return (
        A,
        "successful login right after a brute force from the same IP",
        g.alert(
            rule_id=110101,
            level=12,
            description="sshd: successful login after brute force from the same source",
            groups=["custom", "sshd", "authentication_success", "bruteforce"],
            host=host,
            ts=ts,
            full_log=f"{_syslog_ts(ts)} {host} sshd[{g.rng.randint(1000, 9999)}]: "
            f"Accepted password for {user} from {ip} port {g.rng.randint(30000, 65000)} ssh2",
            data={"srcip": ip, "dstuser": user},
            mitre={
                "id": ["T1110"],
                "tactic": ["Credential Access", "Initial Access"],
                "technique": ["Brute Force"],
            },
        ),
    )


def ssh_failures(g: Gen) -> Example:
    ts, host = g.when(), g.host()
    pid = g.rng.randint(1000, 9999)
    if g.rng.random() < 0.5:
        # single attempt on a user that doesn't exist
        user = g.pick(ATTACKER_NAMES)
        internal = g.rng.random() < 0.2
        ip = g.internal_ip() if internal else g.external_ip()
        label, why = (
            (N, "invalid-user attempt from inside the network; find the source host")
            if internal
            else (B, "single invalid-user attempt from the internet")
        )
        return (
            label,
            why,
            g.alert(
                rule_id=5710,
                level=5,
                description="sshd: Attempt to login using a non-existent user",
                groups=["syslog", "sshd", "authentication_failed", "invalid_login"],
                host=host,
                ts=ts,
                full_log=f"{_syslog_ts(ts)} {host} sshd[{pid}]: Invalid user {user} from {ip} "
                f"port {g.rng.randint(30000, 65000)}",
                data={"srcip": ip, "srcuser": user},
                mitre={
                    "id": ["T1110.001"],
                    "tactic": ["Credential Access"],
                    "technique": ["Password Guessing"],
                },
            ),
        )
    user = g.pick(ADMINS + STAFF + SERVICE)
    ip = g.external_ip() if g.rng.random() < 0.8 else g.internal_ip()
    return (
        N,
        "brute force against a real user; check whether a login from that IP succeeded",
        g.alert(
            rule_id=110100,
            level=10,
            description="sshd: 5 failed passwords for the same user from the same IP in 5 minutes",
            groups=["custom", "sshd", "authentication_failures"],
            host=host,
            ts=ts,
            full_log=f"{_syslog_ts(ts)} {host} sshd[{pid}]: Failed password for {user} from {ip} "
            f"port {g.rng.randint(30000, 65000)} ssh2",
            data={"srcip": ip, "dstuser": user},
            mitre={
                "id": ["T1110.001"],
                "tactic": ["Credential Access"],
                "technique": ["Password Guessing"],
            },
        ),
    )


ROUTINE_COMMANDS = [
    "/usr/bin/apt update",
    "/usr/bin/apt-get -y upgrade",
    "/usr/bin/systemctl restart nginx",
    "/usr/bin/systemctl status postgresql",
    "/usr/bin/journalctl -u nginx --since today",
    "/usr/bin/docker compose pull",
    "/usr/sbin/logrotate -f /etc/logrotate.conf",
]
HIGH_RISK = [
    (
        110310,
        "sudo: audit daemon stopped or disabled",
        "/usr/bin/systemctl stop auditd",
        "T1562.001",
        ["Defense Evasion"],
    ),
    (
        110310,
        "sudo: audit daemon stopped or disabled",
        "/usr/bin/systemctl stop rsyslog",
        "T1562.001",
        ["Defense Evasion"],
    ),
    (
        110320,
        "sudo: authorized_keys modified",
        "/usr/bin/tee -a /root/.ssh/authorized_keys",
        "T1098.004",
        ["Persistence"],
    ),
    (
        110321,
        "sudo: sudoers file edited",
        "/usr/sbin/visudo",
        "T1548.003",
        ["Privilege Escalation", "Defense Evasion"],
    ),
    (
        110322,
        "sudo: setuid bit set on a file",
        "/usr/bin/chmod u+s /usr/bin/find",
        "T1548.001",
        ["Privilege Escalation", "Defense Evasion"],
    ),
    (
        110323,
        "sudo: shadow file read",
        "/usr/bin/cat /etc/shadow",
        "T1003.008",
        ["Credential Access"],
    ),
]


def sudo(g: Gen) -> Example:
    ts, host = g.when(), g.host()
    if g.rng.random() < 0.3:
        rule_id, desc, cmd, tech, tactics = g.rng.choice(HIGH_RISK)
        user = g.pick(ADMINS + STAFF + SERVICE)
        return (
            A,
            "high-risk privileged command",
            g.alert(
                rule_id=rule_id,
                level=g.rng.choice([10, 12]),
                description=desc,
                groups=["custom", "sudo"],
                host=host,
                ts=ts,
                full_log=f"{_syslog_ts(ts)} {host} sudo: {user} : TTY=pts/{g.rng.randint(0, 4)} ; "
                f"PWD=/home/{user} ; USER=root ; COMMAND={cmd}",
                data={"srcuser": user, "dstuser": "root", "command": cmd},
                mitre={"id": [tech], "tactic": tactics, "technique": [desc]},
            ),
        )
    kind = g.pick(["known", "known", "staff"])
    user = g.pick(ADMINS + SERVICE) if kind == "known" else g.pick(STAFF)
    cmd = g.pick(ROUTINE_COMMANDS)
    label, why = (
        (B, "routine command by a known admin or service account")
        if kind == "known"
        else (N, "sudo by a user who isn't on the admin list")
    )
    return (
        label,
        why,
        g.alert(
            rule_id=5402,
            level=3,
            description="Successful sudo to ROOT executed.",
            groups=["syslog", "sudo"],
            host=host,
            ts=ts,
            full_log=f"{_syslog_ts(ts)} {host} sudo: {user} : TTY=pts/{g.rng.randint(0, 4)} ; "
            f"PWD=/home/{user} ; USER=root ; COMMAND={cmd}",
            data={"srcuser": user, "dstuser": "root", "command": cmd},
            mitre=SUDO_MITRE,
        ),
    )


PACKAGES = ["nginx", "postgresql-16", "openssl", "curl", "python3.12", "libc6", "git", "vim"]
DUAL_USE_PACKAGES = ["nmap", "socat", "netcat-traditional", "hydra", "proxychains4"]


def package(g: Gen) -> Example:
    ts, host = g.when((1, 3)), g.host()
    dual_use = g.rng.random() < 0.2
    pkg = g.pick(DUAL_USE_PACKAGES if dual_use else PACKAGES)
    action = g.pick(["installed", "upgrade"]) if not dual_use else "installed"
    label, why = (
        (N, f"dual-use tool {pkg} installed on a server; confirm who needs it")
        if dual_use
        else (B, "package change during the maintenance window")
    )
    return (
        label,
        why,
        g.alert(
            rule_id=2902 if action == "installed" else 2903,
            level=7,
            description="New dpkg (Debian Package) installed."
            if action == "installed"
            else "Dpkg (Debian Package) upgraded.",
            groups=["dpkg", "config_changed"],
            host=host,
            ts=ts,
            full_log=f"{ts:%Y-%m-%d %H:%M:%S} status installed {pkg}:amd64 "
            f"{g.rng.randint(1, 9)}.{g.rng.randint(0, 30)}-{g.rng.randint(1, 5)}",
            data={"package": pkg},
            location="/var/log/dpkg.log",
        ),
    )


BINARIES = ["/usr/bin/python3.12", "/usr/bin/curl", "/usr/sbin/nginx", "/usr/lib/libssl.so.3"]
CONFIG_FILES = ["/etc/hosts", "/etc/ssh/sshd_config", "/etc/resolv.conf", "/etc/passwd"]


def file_integrity(g: Gen) -> Example:
    roll = g.rng.random()
    host = g.host()
    if roll < 0.4:
        ts, path = g.when((1, 3)), g.pick(BINARIES)
        label, why, rule, desc = (
            B,
            "binary updated by a package upgrade",
            550,
            "Integrity checksum changed.",
        )
    elif roll < 0.75:
        ts, path = g.when(), g.pick(CONFIG_FILES)
        label, why, rule, desc = (
            N,
            "config file changed; check the change record",
            550,
            "Integrity checksum changed.",
        )
    elif roll < 0.9:
        ts = g.when()
        path = f"/etc/cron.d/{g.pick(['backup-job', 'cleanup', 'sync', 'update'])}"
        label, why, rule, desc = (
            N,
            "new scheduled job; check what it runs",
            554,
            "File added to the system.",
        )
    else:
        ts, host = g.when(), g.host(web=True)
        path = (
            f"/var/www/html/uploads/{g.pick(['img', 'file', 'tmp'])}_{g.rng.randint(100, 9999)}.php"
        )
        label, why, rule, desc = (
            A,
            "script dropped in the web upload directory",
            554,
            "File added to the system.",
        )
    verb = "modified" if rule == 550 else "added"
    return (
        label,
        why,
        g.alert(
            rule_id=rule,
            level=7 if rule == 550 else 5,
            description=desc,
            groups=["ossec", "syscheck", f"syscheck_entry_{verb}", "syscheck_file"],
            host=host,
            ts=ts,
            full_log=f"File '{path}' {verb}",
            data={"file": path},
            mitre={
                "id": ["T1565.001"],
                "tactic": ["Impact"],
                "technique": ["Stored Data Manipulation"],
            }
            if rule == 550
            else None,
            location="syscheck",
        ),
    )


SCANNER_PATHS = [
    "/wp-login.php",
    "/.env",
    "/phpmyadmin/",
    "/admin.php",
    "/.git/config",
    "/cgi-bin/luci",
]


def web(g: Gen) -> Example:
    ts, host, ip = g.when(), g.host(web=True), g.external_ip()
    roll = g.rng.random()
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    if roll < 0.45:
        path, status = g.pick(SCANNER_PATHS), g.pick(["404", "403"])
        return (
            B,
            "scanner probing for software that isn't there; request failed",
            g.alert(
                rule_id=31101,
                level=5,
                description="Web server 400 error code.",
                groups=["web", "accesslog", "attack"],
                host=host,
                ts=ts,
                full_log=f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 162 "-" "scanner"',
                data={"srcip": ip, "url": path, "id": status},
                location="/var/log/nginx/access.log",
            ),
        )
    if roll < 0.7:
        path = g.pick(SCANNER_PATHS)
        return (
            N,
            "burst of errors from one IP; check whether any request succeeded",
            g.alert(
                rule_id=31151,
                level=10,
                description="Multiple web server 400 error codes from same source ip.",
                groups=["web", "accesslog", "web_scan", "recon"],
                host=host,
                ts=ts,
                full_log=f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" 404 162 "-" "curl/8.5.0"',
                data={"srcip": ip, "url": path, "id": "404"},
                mitre={
                    "id": ["T1595.002"],
                    "tactic": ["Reconnaissance"],
                    "technique": ["Vulnerability Scanning"],
                },
                location="/var/log/nginx/access.log",
            ),
        )
    if roll < 0.85:
        status = g.pick(["200", "403", "404"])
        q = g.pick(["id=1' OR '1'='1", "q=1 UNION SELECT username,password FROM users--"])
        label, why = (
            (N, "SQL injection attempt got a 200; check the response")
            if status == "200"
            else (B, "SQL injection attempt was rejected")
        )
        return (
            label,
            why,
            g.alert(
                rule_id=31103,
                level=7,
                description="SQL injection attempt.",
                groups=["web", "accesslog", "attack", "sql_injection"],
                host=host,
                ts=ts,
                full_log=f'{ip} - - [{stamp}] "GET /search?{q} HTTP/1.1" {status} 512 "-" "sqlmap"',
                data={"srcip": ip, "url": f"/search?{q}", "id": status},
                mitre={
                    "id": ["T1190"],
                    "tactic": ["Initial Access"],
                    "technique": ["Exploit Public-Facing Application"],
                },
                location="/var/log/nginx/access.log",
            ),
        )
    path = f"/uploads/{g.pick(['img', 'file', 'tmp'])}_{g.rng.randint(100, 9999)}.php?cmd=id"
    return (
        A,
        "script in the upload directory executed with a command parameter",
        g.alert(
            rule_id=110500,
            level=12,
            description="Web shell: script in upload directory called with a command parameter",
            groups=["custom", "web", "accesslog", "attack", "web_shell"],
            host=host,
            ts=ts,
            full_log=f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" 200 54 "-" "curl/8.5.0"',
            data={"srcip": ip, "url": path, "id": "200"},
            mitre={"id": ["T1505.003"], "tactic": ["Persistence"], "technique": ["Web Shell"]},
            location="/var/log/nginx/access.log",
        ),
    )


def persistence(g: Gen) -> Example:
    ts, host = g.when(), g.host()
    roll = g.rng.random()
    if roll < 0.3:
        user = g.pick(["mallory", "svc-tmp", "support", "sysadm", *STAFF])
        group = g.pick(["sudo", "wheel"])
        return (
            A,
            "account added to a privileged group",
            g.alert(
                rule_id=110301,
                level=10,
                description="User added to a privileged group (sudo/wheel)",
                groups=["custom", "linux", "adduser", "account_changed"],
                host=host,
                ts=ts,
                full_log=f"{_syslog_ts(ts)} {host} usermod[{g.rng.randint(1000, 9999)}]: "
                f"add '{user}' to group '{group}'",
                data={"dstuser": user, "group": group},
                mitre={
                    "id": ["T1098"],
                    "tactic": ["Persistence", "Privilege Escalation"],
                    "technique": ["Account Manipulation"],
                },
            ),
        )
    if roll < 0.55:
        user = g.pick(["carol", "dave", "erin", "svc-report", "intern1"])
        uid = g.rng.randint(1003, 1100)
        return (
            N,
            "new local user; legitimate only with an onboarding ticket",
            g.alert(
                rule_id=5902,
                level=8,
                description="New user added to the system.",
                groups=["syslog", "adduser"],
                host=host,
                ts=ts,
                full_log=f"{_syslog_ts(ts)} {host} useradd[{g.rng.randint(1000, 9999)}]: "
                f"new user: name={user}, UID={uid}, GID={uid}, home=/home/{user}, shell=/bin/bash",
                data={"dstuser": user},
                mitre={
                    "id": ["T1136.001"],
                    "tactic": ["Persistence"],
                    "technique": ["Local Account"],
                },
            ),
        )
    user = g.pick(WEB_USERS + SERVICE)
    host = g.host(web=user in WEB_USERS)
    label, why = (
        (A, "crontab changed by a web server account")
        if user in WEB_USERS
        else (B, "crontab updated by automation")
    )
    return (
        label,
        why,
        g.alert(
            rule_id=110600 if user in WEB_USERS else 2832,
            level=10 if user in WEB_USERS else 5,
            description="Crontab modified by a web server account"
            if user in WEB_USERS
            else "Crontab entry changed.",
            groups=["custom", "cron", "persistence"] if user in WEB_USERS else ["syslog", "cron"],
            host=host,
            ts=ts,
            full_log=f"{_syslog_ts(ts)} {host} crontab[{g.rng.randint(1000, 9999)}]: "
            f"({user}) REPLACE ({user})",
            data={"srcuser": user},
            mitre={
                "id": ["T1053.003"],
                "tactic": ["Execution", "Persistence", "Privilege Escalation"],
                "technique": ["Cron"],
            }
            if user in WEB_USERS
            else None,
            location="/var/log/syslog",
        ),
    )


def execution(g: Gen) -> Example:
    ts, host = g.when(), g.host()
    if g.rng.random() < 0.5:
        tool = g.pick(
            [
                "./ngrok tcp 22",
                "./chisel client 203.0.113.9:443 R:socks",
                "frpc -c frpc.ini",
                "ssh -R 4444:localhost:22 tunnel@198.51.100.9",
            ]
        )
        user = g.pick(WEB_USERS + STAFF)
        return (
            A,
            "tunnelling tool started",
            g.alert(
                rule_id=110400,
                level=12,
                description="Tunnelling or remote-access tool executed",
                groups=["custom", "audit", "command_and_control"],
                host=host,
                ts=ts,
                full_log=_audit(g, ts, tool),
                data={"user": user, "command": tool},
                mitre={
                    "id": ["T1572"],
                    "tactic": ["Command and Control"],
                    "technique": ["Protocol Tunneling"],
                },
                location="/var/log/audit/audit.log",
            ),
        )
    user = g.pick(ADMINS + STAFF + WEB_USERS)
    cmd = g.pick(
        ["history -c", "rm -f ~/.bash_history", "unset HISTFILE", "shred -u ~/.bash_history"]
    )
    return (
        A,
        "shell history deliberately cleared",
        g.alert(
            rule_id=110330,
            level=10,
            description="Shell history cleared",
            groups=["custom", "audit", "defense_evasion"],
            host=host,
            ts=ts,
            full_log=_audit(g, ts, cmd),
            data={"user": user, "command": cmd},
            mitre={
                "id": ["T1070.003"],
                "tactic": ["Defense Evasion"],
                "technique": ["Clear Command History"],
            },
            location="/var/log/audit/audit.log",
        ),
    )


def host_events(g: Gen) -> Example:
    ts, host = g.when(), g.host()
    roll = g.rng.random()
    if roll < 0.3:
        return (
            B,
            "agent restarted",
            g.alert(
                rule_id=503,
                level=3,
                description="Wazuh agent started.",
                groups=["ossec"],
                host=host,
                ts=ts,
                full_log=f"ossec: Agent started: '{host}->any'.",
                location="wazuh-agent",
            ),
        )
    if roll < 0.6:
        port = g.pick(["80", "443", "5432", "8080", "9100"])
        common = True
        if g.rng.random() < 0.5:
            port, common = g.pick(["4444", "1337", "31337", "6667", "9001"]), False
        label, why = (
            (B, "service listening on its usual port after a deploy")
            if common
            else (N, "new listener on an unusual port; identify the process")
        )
        proc = (
            g.pick(["nginx", "postgres", "node_exporter"])
            if common
            else g.pick(["python3", "nc", "perl", "bash"])
        )
        return (
            label,
            why,
            g.alert(
                rule_id=533,
                level=7,
                description="Listened ports status (netstat) changed (new port opened or closed).",
                groups=["ossec"],
                host=host,
                ts=ts,
                full_log=f"ossec: output: 'netstat listening ports':\ntcp 0.0.0.0:{port} 0.0.0.0:* "
                f"{g.rng.randint(200, 9999)}/{proc}",
                location="netstat listening ports",
            ),
        )
    if roll < 0.8:
        finding = g.pick(
            [
                "Trojaned version of file '/bin/ps' detected.",
                "Trojaned version of file '/usr/bin/netstat' detected.",
                "File '/dev/shm/.x' present on /dev. Possible hidden file.",
                "Process '4242' hidden from /proc. Possible kernel level rootkit.",
            ]
        )
        return (
            A,
            "rootcheck found signs of a compromised host",
            g.alert(
                rule_id=510,
                level=7,
                description="Host-based anomaly detection event (rootcheck).",
                groups=["ossec", "rootcheck"],
                host=host,
                ts=ts,
                full_log=finding,
                data={"title": finding},
                location="rootcheck",
            ),
        )
    positives = g.rng.choice([1, 2, 3, 8, 15, 24, 41, 55])
    path = (
        f"/tmp/{g.pick(['.x', '.cache', 'tmp'])}/{g.pick(['kworkerd', 'update', 'a.out', 'dbus'])}"
    )
    label, why = (
        (A, "file flagged as malicious by many engines")
        if positives >= 5
        else (N, "file flagged by very few engines; could be a false positive")
    )
    return (
        label,
        why,
        g.alert(
            rule_id=87105,
            level=12,
            description=f"VirusTotal: Alert - {path} - {positives} engines detected this file",
            groups=["virustotal"],
            host=host,
            ts=ts,
            full_log=f"VirusTotal: Alert - {path} - {positives} engines detected this file",
            data={
                "virustotal": {"positives": str(positives), "total": "68", "source": {"file": path}}
            },
            location="virustotal",
        ),
    )


SCENARIOS: list[tuple[Callable[[Gen], Example], float]] = [
    (ssh_login, 0.20),
    (ssh_login_after_bruteforce, 0.03),
    (ssh_failures, 0.12),
    (sudo, 0.14),
    (package, 0.07),
    (file_integrity, 0.10),
    (web, 0.14),
    (persistence, 0.07),
    (execution, 0.05),
    (host_events, 0.08),
]


def generate(n: int, seed: int = 0, label_noise: float = 0.0) -> list[dict[str, Any]]:
    """Return ``n`` records in the same shape as the golden set.

    ``label_noise`` flips that fraction of labels at random, to mimic the
    disagreement real analyst labels have.
    """
    rng = random.Random(seed)
    g = Gen(rng)
    funcs = [f for f, _ in SCENARIOS]
    weights = [w for _, w in SCENARIOS]
    records = []
    for i in range(n):
        scenario = rng.choices(funcs, weights)[0]
        label, why, alert = scenario(g)
        if label_noise and rng.random() < label_noise:
            label = rng.choice([lab for lab in Label if lab is not label])
            why = f"(noisy label) {why}"
        records.append(
            {
                "id": f"gen-{seed}-{i:05d}",
                "label": label.value,
                "rationale": why,
                "scenario": scenario.__name__,
                "alert": alert,
            }
        )
    return records
