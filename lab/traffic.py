"""Write live log events into the lab's Wazuh manager.

This produces log *lines*, not alerts: Wazuh decodes them with its stock
decoders and decides itself what to alert on, exactly as it would for a real
server. Each scenario writes the lines one activity would leave behind
(a brute force, a routine deploy, a web shell being used, ...).

    python3 traffic.py run              # random scenarios forever (default)
    python3 traffic.py once bruteforce  # one scenario, then exit
    python3 traffic.py burst            # every scenario once, then exit
    python3 traffic.py list

All values are synthetic: RFC 5737 addresses, made-up users, lab-* hosts.
"""

from __future__ import annotations

import os
import random
import sys
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

LOG_DIR = Path(os.environ.get("LAB_LOG_DIR", "/var/log/lab"))
AUTH_LOG = LOG_DIR / "auth.log"
ACCESS_LOG = LOG_DIR / "access.log"
PAUSE = (float(os.environ.get("LAB_MIN_PAUSE", "4")), float(os.environ.get("LAB_MAX_PAUSE", "12")))

rng = random.Random(int(os.environ["LAB_SEED"])) if os.environ.get("LAB_SEED") else random.Random()

HOSTS = ["lab-01", "lab-02", "lab-03", "lab-db-01"]
WEB_HOSTS = ["lab-web-01"]


def internal_ip() -> str:
    return f"192.0.2.{rng.randint(20, 250)}"


def external_ip() -> str:
    return f"{rng.choice(['198.51.100', '203.0.113'])}.{rng.randint(1, 254)}"


def pid() -> int:
    return rng.randint(1000, 65000)


def port() -> int:
    return rng.randint(32768, 60999)


def syslog(host: str, program: str, message: str) -> None:
    stamp = datetime.now().strftime("%b %e %H:%M:%S")
    write(AUTH_LOG, f"{stamp} {host} {program}: {message}")


def access(ip: str, request: str, status: int, size: int, agent: str) -> None:
    stamp = datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")
    write(ACCESS_LOG, f'{ip} - - [{stamp}] "{request} HTTP/1.1" {status} {size} "-" "{agent}"')


def write(path: Path, line: str) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    print(f"  {path.name}: {line}", flush=True)


def sudo(host: str, user: str, command: str) -> None:
    syslog(
        host,
        "sudo",
        f"{user:>8} : TTY=pts/{rng.randint(0, 3)} ; PWD=/home/{user} ; USER=root ; "
        f"COMMAND={command}",
    )


# --- scenarios ---------------------------------------------------------------


def admin_login() -> None:
    """An admin logs in with their key from the office network."""
    host = rng.choice(HOSTS)
    syslog(
        host,
        f"sshd[{pid()}]",
        f"Accepted publickey for alice from {internal_ip()} port {port()} ssh2",
    )


def routine_deploy() -> None:
    """The deploy account logs in with its key and restarts a service."""
    host = rng.choice(WEB_HOSTS)
    syslog(
        host,
        f"sshd[{pid()}]",
        f"Accepted publickey for deploy from {internal_ip()} port {port()} ssh2",
    )
    time.sleep(1)
    sudo(
        host,
        "deploy",
        rng.choice(["/usr/bin/systemctl restart nginx", "/usr/bin/systemctl reload nginx"]),
    )


def service_login_external() -> None:
    """A service account logs in with a password from the internet."""
    host = rng.choice(HOSTS)
    user = rng.choice(["deploy", "backup"])
    syslog(
        host,
        f"sshd[{pid()}]",
        f"Accepted password for {user} from {external_ip()} port {port()} ssh2",
    )


def admin_login_external() -> None:
    """An admin logs in from an unfamiliar external address."""
    host = rng.choice(HOSTS)
    syslog(
        host,
        f"sshd[{pid()}]",
        f"Accepted publickey for alice from {external_ip()} port {port()} ssh2",
    )


def invalid_user() -> None:
    """Internet background noise: a login attempt for a user that doesn't exist."""
    host = rng.choice(HOSTS)
    user = rng.choice(["admin", "test", "oracle", "ubuntu", "guest"])
    syslog(host, f"sshd[{pid()}]", f"Invalid user {user} from {external_ip()} port {port()}")


def bruteforce(succeed: bool | None = None) -> None:
    """Password guessing against a real user; sometimes it works."""
    host, ip = rng.choice(HOSTS), external_ip()
    user = rng.choice(["bob", "alice", "carol"])
    for _ in range(9):
        syslog(host, f"sshd[{pid()}]", f"Failed password for {user} from {ip} port {port()} ssh2")
        time.sleep(0.3)
    if succeed if succeed is not None else rng.random() < 0.4:
        # Longer than logcollector's 2 s read loop, so the login reaches Wazuh
        # in a later batch than the failures.
        time.sleep(3)
        syslog(host, f"sshd[{pid()}]", f"Accepted password for {user} from {ip} port {port()} ssh2")


def bruteforce_success() -> None:
    """Brute force that ends in a successful login from the same address."""
    bruteforce(succeed=True)


def stop_auditing() -> None:
    """Someone stops the audit daemon through sudo."""
    sudo(rng.choice(HOSTS), rng.choice(["bob", "carol"]), "/usr/bin/systemctl stop auditd")


def ssh_key_persistence() -> None:
    """A key is appended to root's authorized_keys through sudo."""
    sudo(rng.choice(HOSTS), "bob", "/usr/bin/tee -a /root/.ssh/authorized_keys")


def new_user() -> None:
    """A new local account is created."""
    host, name = rng.choice(HOSTS), rng.choice(["carol", "dave", "erin", "svc-report"])
    uid = rng.randint(1003, 1100)
    syslog(
        host,
        f"useradd[{pid()}]",
        f"new user: name={name}, UID={uid}, GID={uid}, home=/home/{name}, "
        "shell=/bin/bash, from=/dev/pts/0",
    )


def sudo_group_add() -> None:
    """An account is added to the sudo group."""
    host, name = rng.choice(HOSTS), rng.choice(["mallory", "svc-tmp", "dave"])
    syslog(host, f"usermod[{pid()}]", f"add '{name}' to group '{rng.choice(['sudo', 'wheel'])}'")


def web_scan() -> None:
    """A scanner probes for software the site doesn't run."""
    ip = external_ip()
    paths = [
        "/wp-login.php",
        "/.env",
        "/phpmyadmin/",
        "/admin.php",
        "/.git/config",
        "/cgi-bin/luci",
        "/xmlrpc.php",
        "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    ]
    for path in rng.sample(paths, k=rng.randint(3, len(paths))):
        access(ip, f"GET {path}", 404, 162, "Mozilla/5.0 (compatible; scanner/1.0)")
        time.sleep(0.2)


def sql_injection() -> None:
    """SQL injection attempts against a search page."""
    ip = external_ip()
    for q in [
        "id=1%27%20OR%20%271%27=%271",
        "q=1%20UNION%20SELECT%20username,password%20FROM%20users--",
    ]:
        access(ip, f"GET /search?{q}", rng.choice([403, 500]), 512, "sqlmap/1.8")
        time.sleep(0.5)


def web_shell() -> None:
    """A script dropped in the uploads directory is called with a command."""
    ip = external_ip()
    name = f"img_{rng.randint(100, 9999)}.php"
    for cmd in ["id", "uname%20-a", "cat%20/etc/passwd"]:
        access(ip, f"GET /uploads/{name}?cmd={cmd}", 200, rng.randint(40, 900), "curl/8.5.0")
        time.sleep(0.5)


SCENARIOS: dict[str, tuple[Callable[[], None], float]] = {
    "admin_login": (admin_login, 0.18),
    "routine_deploy": (routine_deploy, 0.14),
    "invalid_user": (invalid_user, 0.14),
    "web_scan": (web_scan, 0.10),
    "bruteforce": (bruteforce, 0.08),
    "admin_login_external": (admin_login_external, 0.06),
    "new_user": (new_user, 0.05),
    "sql_injection": (sql_injection, 0.05),
    "service_login_external": (service_login_external, 0.04),
    "bruteforce_success": (bruteforce_success, 0.04),
    "stop_auditing": (stop_auditing, 0.03),
    "ssh_key_persistence": (ssh_key_persistence, 0.03),
    "sudo_group_add": (sudo_group_add, 0.03),
    "web_shell": (web_shell, 0.03),
}


def play(name: str) -> None:
    func = SCENARIOS[name][0]
    print(f"[{datetime.now():%H:%M:%S}] {name}: {func.__doc__}", flush=True)
    func()


def main(argv: list[str]) -> int:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    for path in (AUTH_LOG, ACCESS_LOG):
        path.touch()
    mode = argv[1] if len(argv) > 1 else "run"
    if mode == "list":
        for name, (func, _) in SCENARIOS.items():
            print(f"{name:<24}{func.__doc__}")
        return 0
    if mode == "once":
        if len(argv) < 3 or argv[2] not in SCENARIOS:
            print(f"usage: traffic.py once <{'|'.join(SCENARIOS)}>", file=sys.stderr)
            return 2
        play(argv[2])
        return 0
    if mode == "burst":
        for name in SCENARIOS:
            play(name)
            time.sleep(2)
        return 0
    names = list(SCENARIOS)
    weights = [w for _, w in SCENARIOS.values()]
    while True:
        play(rng.choices(names, weights)[0])
        time.sleep(rng.uniform(*PAUSE))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
