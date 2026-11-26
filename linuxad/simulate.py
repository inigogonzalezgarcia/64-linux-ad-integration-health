"""The fictional demo: Litware Engineering, reviewing its Linux hosts joined to Active Directory on Thursday 26 November
2026. Engineering workstations and laptops on Ubuntu in Madrid and Bilbao, servers on Red Hat Enterprise Linux and Ubuntu
in the data centre and the DMZ, the Linux computer objects in AD and the groups that grant sudo. Every name, address and
figure is made up; the problems are placed on purpose. The output is deterministic: the same files every run."""
from __future__ import annotations

import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

REVIEW = datetime(2026, 11, 26, 9, 0)
REALM = "CORP.LITWARE.EXAMPLE"
DOMAIN = "corp.litware.example"

SETTINGS = {
    "organisation": "Litware Engineering",
    "review": REVIEW.strftime("%Y-%m-%d %H:%M:%S"),
    "join_roles": ["server", "desktop", "laptop"],
    "report_days": 2,
    "seen_days": 7,
    "stale_days": 90,
    "machine_pwd_days": 60,
    "kerberos_skew": 300,
    "warn_offset": 60,
    "ntp_sources": ["dc01", "dc02", "dc03", "ntp.corp.litware.example"],
    "sudo_max": 15,
    "score_amber": 95,
    "score_red": 85,
    "previous_score": 91.8,
    "owners": {"linux": "Iván Castro (Linux)", "identity": "Elena Ramos (Identity)", "network": "Hugo Serrano (Network)"},
}

FIRST = ["lucia", "mateo", "sofia", "hugo", "martina", "leo", "paula", "daniel", "julia", "alvaro", "carmen", "pablo", "irene", "diego", "noa",
         "adrian", "elena", "marcos", "sara", "javier", "laura", "ruben", "alba", "ivan", "clara", "sergio", "nerea", "raul", "eva", "oscar"]
LAST = ["garcia", "lopez", "martin", "sanchez", "romero", "navarro", "torres", "dominguez", "vazquez", "ramos", "gil", "serrano", "molina",
        "morales", "ortega", "delgado", "castro", "ortiz", "rubio", "marin", "sanz", "nunez", "iglesias", "medina", "garrido"]

SERVERS = [  # name, OS, site, owner
    ("app-erp-01", "RHEL 9.4", "Data centre", "ERP team"), ("app-erp-02", "RHEL 9.4", "Data centre", "ERP team"),
    ("db-report-01", "RHEL 8.10", "Data centre", "Data team"), ("db-report-02", "RHEL 8.10", "Data centre", "Data team"),
    ("db-pg-01", "RHEL 9.4", "Data centre", "Data team"), ("db-pg-02", "RHEL 9.4", "Data centre", "Data team"),
    ("git-01", "Ubuntu 24.04 LTS", "Data centre", "DevOps"), ("build-01", "Ubuntu 22.04 LTS", "Data centre", "DevOps"),
    ("build-02", "Ubuntu 22.04 LTS", "Data centre", "DevOps"), ("artifact-01", "Ubuntu 24.04 LTS", "Data centre", "DevOps"),
    ("analytics-worker-01", "RHEL 9.4", "Data centre", "Data team"), ("analytics-worker-02", "RHEL 9.4", "Data centre", "Data team"),
    ("mon-01", "Ubuntu 24.04 LTS", "Data centre", "Linux team"), ("mon-02", "Ubuntu 24.04 LTS", "Data centre", "Linux team"),
    ("jump-01", "RHEL 9.4", "Data centre", "Linux team"), ("log-01", "RHEL 9.4", "Data centre", "Linux team"),
    ("file-lnx-01", "RHEL 9.4", "Data centre", "Linux team"), ("backup-proxy-01", "Ubuntu 22.04 LTS", "Data centre", "Linux team"),
    ("cad-lic-01", "RHEL 8.10", "Data centre", "Engineering"), ("plm-app-01", "RHEL 9.4", "Data centre", "Engineering"),
    ("plm-app-02", "RHEL 9.4", "Data centre", "Engineering"), ("sim-hpc-01", "RHEL 9.4", "Data centre", "Engineering"),
    ("sim-hpc-02", "RHEL 9.4", "Data centre", "Engineering"), ("sim-hpc-03", "RHEL 9.4", "Data centre", "Engineering"),
    ("sim-hpc-04", "RHEL 9.4", "Data centre", "Engineering"), ("print-lnx-01", "Ubuntu 22.04 LTS", "Data centre", "Linux team"),
    ("web-dmz-01", "Ubuntu 24.04 LTS", "DMZ", "Web team"), ("web-dmz-02", "Ubuntu 24.04 LTS", "DMZ", "Web team"),
    ("sftp-dmz-01", "RHEL 9.4", "DMZ", "Integration team"), ("proxy-dmz-01", "Ubuntu 24.04 LTS", "DMZ", "Network team"),
]
NO_PTR = ["app-erp-01", "app-erp-02", "db-pg-01", "db-pg-02", "plm-app-01", "plm-app-02", "sim-hpc-01", "sim-hpc-02", "sim-hpc-03"]
LOCAL_SUDO = {"db-report-01": "jvidal", "db-report-02": "jvidal", "cad-lic-01": "flexadmin2", "sim-hpc-01": "contractor1;contractor2",
              "file-lnx-01": "oldadmin", "print-lnx-01": "tech.visit"}
ORPHANS = ["UBU-WS-OLD01", "UBU-WS-OLD02", "UBU-WS-OLD03", "RHEL7-APP01", "RHEL7-APP02", "TMPL-RHEL9", "TEST-SSSD-01", "BIO-WS-019",
           "BIO-WS-020", "MAD-WS-041", "LT-ENG-031"]
UNKNOWN = ["TEST-RHEL9-TMP", "ML-GPU-01"]


def _users(rnd: random.Random) -> list:
    out, seen = [], set()
    for i in range(70):
        u = f"{FIRST[i % len(FIRST)]}.{LAST[(i * 7) % len(LAST)]}"
        if u in seen:
            continue
        seen.add(u)
        out.append([u, "yes", (REVIEW - timedelta(days=rnd.randint(0, 6), hours=rnd.randint(0, 20))).strftime("%Y-%m-%d %H:%M:%S")])
    return out


def _groups(users: list) -> tuple[list, list]:
    names = [u[0] for u in users]
    admins = names[:14]
    # two leavers disabled, two admins idle for months
    for u in users:
        if u[0] in (admins[3], admins[9]):
            u[1] = "no"
            u[2] = (REVIEW - timedelta(days=150)).strftime("%Y-%m-%d %H:%M:%S")
        if u[0] in (admins[6], admins[12]):
            u[2] = (REVIEW - timedelta(days=118 + (6 if u[0] == admins[6] else 0))).strftime("%Y-%m-%d %H:%M:%S")
    dba = names[14:20]
    eng = names[20:32]
    devops = names[42:48]
    rows = [["linux-admins", m] for m in admins] + [["dba-sudo", m] for m in dba] + [["eng-ws-sudo", m] for m in eng] + [["devops-sudo", m] for m in devops]
    rows += [["linux-login", m] for m in admins + dba + devops] + [["eng-ws-login", m] for m in eng + names[48:]]
    return rows, users


def _hosts(rnd: random.Random) -> list:
    hosts = []
    for name, os_, site, owner in SERVERS:
        hosts.append([name, os_, "server", site, owner, "yes", ""])
    for i in range(1, 31):
        hosts.append([f"mad-ws-{i:03d}", "Ubuntu 24.04 LTS", "desktop", "Madrid", "Engineering", "yes", ""])
    for i in range(1, 17):
        hosts.append([f"bio-ws-{i:03d}", "Ubuntu 24.04 LTS", "desktop", "Bilbao", "Engineering", "yes", ""])
    for i in range(1, 13):
        hosts.append([f"lt-eng-{i:03d}", "Ubuntu 22.04 LTS" if i % 3 == 0 else "Ubuntu 24.04 LTS", "laptop", "Madrid" if i % 2 else "Bilbao", "Engineering", "yes", ""])
    hosts.append(["lab-ws-03", "Ubuntu 24.04 LTS", "desktop", "Madrid", "Engineering", "yes", ""])
    for h in hosts:
        h[6] = (REVIEW - timedelta(minutes=rnd.randint(5, 600))).strftime("%Y-%m-%d %H:%M:%S")
    seen_old = {"lt-eng-004": 19, "lt-eng-009": 12, "mad-ws-027": 9}
    for h in hosts:
        if h[0] in seen_old:
            h[6] = (REVIEW - timedelta(days=seen_old[h[0]], hours=3)).strftime("%Y-%m-%d %H:%M:%S")
        if h[0] in ("print-lnx-01", "cad-lic-01"):
            h[5] = "no"
    return hosts


def _checks(rnd: random.Random, hosts: list) -> list:
    rows = []
    silent = {"lt-eng-004": 19, "lt-eng-009": 12, "mad-ws-027": 9, "sim-hpc-04": 5}
    for name, os_, role, site, owner, managed, seen in hosts:
        if name in silent:
            when = REVIEW - timedelta(days=silent[name], hours=2)
        else:
            when = REVIEW - timedelta(minutes=rnd.randint(30, 400))
        joined = "no" if name in ("lab-ws-03", "backup-proxy-01") else "yes"
        policy, permitted = "allow-permitted-logins", ("linux-login" if role == "server" else "eng-ws-login")
        if name in ("build-01", "build-02", "jump-01"):
            policy, permitted = "allow-realm-logins", ""
        kvno = rnd.choice([2, 3, 4, 5, 6])
        testjoin, sssd, online = "ok", "active", "online"
        if name == "db-report-02":
            testjoin, kvno = "fail", 3
        if name == "analytics-worker-01":
            testjoin, kvno = "fail", 7
        if name == "analytics-worker-02":
            kvno = 8
        if name == "mon-02":
            sssd, online = "failed", ""
        if site == "Bilbao" and role == "desktop" and name in ("bio-ws-003", "bio-ws-007", "bio-ws-011", "bio-ws-012", "bio-ws-015"):
            online = "offline"
        source = rnd.choice(["dc01.corp.litware.example", "dc02.corp.litware.example"]) if site != "Bilbao" else "dc03.corp.litware.example"
        offset = round(rnd.uniform(-0.8, 0.8), 3)
        if name == "sftp-dmz-01":
            source, offset = "2.pool.ntp.org", 412.6
        if name == "web-dmz-02":
            source, offset = "ntp.ubuntu.com", -74.2
        if name == "proxy-dmz-01":
            source = "time.cloudflare.com"
        forward = "mismatch" if name == "lt-eng-007" else "ok"
        reverse = "missing" if name in NO_PTR else "ok"
        sudo = ""
        if role == "server":
            sudo = "linux-admins"
            if name.startswith("db-"):
                sudo += ";dba-sudo"
            if name.startswith(("build", "artifact", "git")):
                sudo += ";devops-sudo"
            if name in ("build-01", "build-02"):
                sudo += ";domain users"
        else:
            sudo = "eng-ws-sudo"
        rows.append([name, when.strftime("%Y-%m-%d %H:%M:%S"), REALM if joined == "yes" else "", joined, policy if joined == "yes" else "",
                     permitted if joined == "yes" else "", testjoin if joined == "yes" else "", kvno if joined == "yes" else "",
                     sssd if joined == "yes" else "", online if joined == "yes" else "", source, offset, forward, reverse,
                     sudo if joined == "yes" else "", LOCAL_SUDO.get(name, "")])
    return rows


def _computers(rnd: random.Random, hosts: list, checks: list) -> list:
    kv = {c[0]: c[7] for c in checks}
    out = []
    for name, os_, role, site, owner, managed, seen in hosts:
        if name in ("lab-ws-03", "backup-proxy-01", "git-01") or name.startswith("analytics-worker"):
            continue
        k = kv[name]
        if name == "db-report-02":
            k = 5                                  # the account was reset from AD
        pwd = REVIEW - timedelta(days=rnd.randint(1, 29))
        if name in ("lt-eng-002", "lt-eng-010", "lt-eng-011"):
            pwd = REVIEW - timedelta(days={"lt-eng-002": 104, "lt-eng-010": 131, "lt-eng-011": 77}[name])
        ou = "OU=Linux Servers,OU=Computers,DC=corp,DC=litware,DC=example" if role == "server" else "OU=Linux Workstations,OU=Computers,DC=corp,DC=litware,DC=example"
        out.append([name.upper()[:15], f"{name}.{DOMAIN}", "yes", os_.replace(" LTS", "").replace("RHEL", "Red Hat Enterprise Linux"),
                    pwd.strftime("%Y-%m-%d %H:%M:%S"), (REVIEW - timedelta(hours=rnd.randint(1, 30))).strftime("%Y-%m-%d %H:%M:%S"), k, ou])
    # two hosts whose names share the first 15 characters, so the join gave them the same account
    out.append(["ANALYTICS-WORKE", f"analytics-worker-02.{DOMAIN}", "yes", "Red Hat Enterprise Linux 9.4", (REVIEW - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S"),
                (REVIEW - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"), 8, "OU=Linux Servers,OU=Computers,DC=corp,DC=litware,DC=example"])
    for i, n in enumerate(ORPHANS):
        out.append([n, f"{n.lower()}.{DOMAIN}", "yes", "Ubuntu 22.04" if "UBU" in n or "WS" in n or "LT" in n else "Red Hat Enterprise Linux 7.9",
                    (REVIEW - timedelta(days=140 + 23 * i)).strftime("%Y-%m-%d %H:%M:%S"), (REVIEW - timedelta(days=120 + 21 * i)).strftime("%Y-%m-%d %H:%M:%S"),
                    2, "OU=Linux Workstations,OU=Computers,DC=corp,DC=litware,DC=example"])
    for i, n in enumerate(UNKNOWN):
        out.append([n, f"{n.lower()}.{DOMAIN}", "yes", "Red Hat Enterprise Linux 9.4" if "RHEL" in n else "Ubuntu 24.04",
                    (REVIEW - timedelta(days=12 + i)).strftime("%Y-%m-%d %H:%M:%S"), (REVIEW - timedelta(days=1 + i, hours=4)).strftime("%Y-%m-%d %H:%M:%S"),
                    2, "CN=Computers,DC=corp,DC=litware,DC=example"])
    out.append(["RHEL6-OLD", f"rhel6-old.{DOMAIN}", "no", "Red Hat Enterprise Linux 6.10", "2023-02-01 10:00:00", "2023-01-30 10:00:00", 2,
                "OU=Disabled,DC=corp,DC=litware,DC=example"])
    return sorted(out)


def _csv(path: Path, header: list[str], rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def write(folder: Path) -> Path:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(64)
    hosts = _hosts(rnd)
    checks = _checks(rnd, hosts)
    groups, users = _groups(_users(rnd))
    _csv(folder / "hosts.csv", ["Host", "OS", "Role", "Site", "Owner", "Landscape", "LastSeen"], hosts)
    _csv(folder / "hostcheck.csv", ["Host", "Collected", "Realm", "Joined", "LoginPolicy", "PermittedGroups", "TestJoin", "Kvno", "SSSD", "Online",
                                    "TimeSource", "Offset", "DNSForward", "DNSReverse", "SudoGroups", "LocalSudo"], checks)
    _csv(folder / "adcomputers.csv", ["Name", "DNSHostName", "Enabled", "OperatingSystem", "PasswordLastSet", "LastLogon", "Kvno", "OU"],
         _computers(rnd, hosts, checks))
    _csv(folder / "adgroups.csv", ["Group", "Member"], groups)
    _csv(folder / "adusers.csv", ["User", "Enabled", "LastLogon"], users)
    (folder / "settings.json").write_text(json.dumps(SETTINGS, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return folder
