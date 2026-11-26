"""Loading: the Linux inventory (hosts.csv, from Landscape or the CMDB), what the read-only collector found on each host
(hostcheck.csv: realm, trust, keytab, SSSD, time, DNS, logins and sudo), the Linux computer objects in Active Directory
(adcomputers.csv), the members of the groups the hosts use (adgroups.csv), the domain users (adusers.csv) and the review
settings (settings.json). Forgiving column names, into plain dataclasses. hosts.csv and hostcheck.csv are required."""
from __future__ import annotations

import csv
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

HOST_ALIASES = {
    "host": ["Host", "Hostname", "Computer", "Name"],
    "os": ["OS", "Operating system", "Distribution"],
    "role": ["Role", "Type"],
    "site": ["Site", "Location"],
    "owner": ["Owner", "Team"],
    "managed": ["Landscape", "Managed", "Registered"],
    "seen": ["LastSeen", "Last seen", "LastPing", "Last ping"],
}
CHECK_ALIASES = {
    "host": ["Host", "Hostname"],
    "collected": ["Collected", "Time", "Date"],
    "realm": ["Realm", "Domain"],
    "joined": ["Joined", "Configured"],
    "policy": ["LoginPolicy", "Login policy", "AccessProvider"],
    "permitted": ["PermittedGroups", "Permitted groups", "AllowGroups"],
    "testjoin": ["TestJoin", "Trust", "adcli testjoin"],
    "kvno": ["Kvno", "KeytabKvno", "Keytab kvno"],
    "sssd": ["SSSD", "SssdService"],
    "online": ["Online", "SssdOnline", "Domain status"],
    "source": ["TimeSource", "NTP source", "Reference"],
    "offset": ["Offset", "OffsetToDC", "Offset seconds"],
    "forward": ["DNSForward", "DNS forward", "A record"],
    "reverse": ["DNSReverse", "DNS reverse", "PTR"],
    "sudo_groups": ["SudoGroups", "Sudo groups"],
    "sudo_local": ["LocalSudo", "Local sudo", "SudoUsers"],
}
ADC_ALIASES = {
    "name": ["Name", "ComputerName", "SamAccountName"],
    "dns": ["DNSHostName", "DnsHostName", "FQDN"],
    "enabled": ["Enabled"],
    "os": ["OperatingSystem", "OS"],
    "pwd": ["PasswordLastSet", "pwdLastSet"],
    "logon": ["LastLogon", "LastLogonDate", "LastLogonTimestamp"],
    "kvno": ["Kvno", "msDS-KeyVersionNumber", "KeyVersionNumber"],
    "ou": ["OU", "DistinguishedName", "Path"],
}
GROUP_ALIASES = {"group": ["Group", "GroupName"], "member": ["Member", "User", "SamAccountName"]}
USER_ALIASES = {"user": ["User", "SamAccountName", "UserPrincipalName"], "enabled": ["Enabled"], "logon": ["LastLogon", "LastLogonDate"]}
FILES = {"hosts.csv": "Linux inventory", "hostcheck.csv": "Host checks", "adcomputers.csv": "AD computer objects", "adgroups.csv": "AD group members",
         "adusers.csv": "AD users"}
OPEN_POLICIES = ("allow-realm-logins", "allow-any-login", "permit")


def _norm(s) -> str:
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", s).strip()


def yes(v) -> bool:
    return _norm(v) in {"yes", "y", "true", "1", "x", "ok", "active", "online", "kerberos-member"}


def short(name: str) -> str:
    """dc01.corp.example / CORP\\DC01$ / dc01$ -> dc01"""
    n = str(name or "").strip().split("\\")[-1].rstrip("$")
    return n.split(".")[0].lower()


def account(name: str) -> str:
    """CORP\\ana.gil, ana.gil@corp.example -> ana.gil"""
    return str(name or "").strip().split("\\")[-1].split("@")[0].lower()


def group(name: str) -> str:
    """%linux-admins@corp.example, CORP\\Linux Admins, %domain\\ users -> linux-admins / linux admins / domain users"""
    g = str(name or "").strip().lstrip("%").replace("\\ ", " ")
    return g.split("\\")[-1].split("@")[0].lower()


def parse_dt(v) -> datetime | None:
    s = str(v or "").strip().replace("Z", "")
    if "." in s and "T" in s:
        s = s.split(".")[0]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def items(v) -> list[str]:
    return [x.strip() for x in re.split(r"[;|,]", str(v or "")) if x.strip()]


def number(v) -> float | None:
    try:
        return float(str(v).replace(",", ".")) if str(v or "").strip() else None
    except ValueError:
        return None


@dataclass
class Host:
    host: str
    os: str = ""
    role: str = "server"
    site: str = ""
    owner: str = ""
    managed: bool = True
    seen: datetime | None = None


@dataclass
class Check:
    host: str
    collected: datetime | None = None
    realm: str = ""
    joined: bool = False
    policy: str = ""
    permitted: list = field(default_factory=list)
    testjoin: str = ""                        # ok, fail or empty (not run)
    kvno: int | None = None
    sssd: str = ""                            # active, failed, inactive
    online: str = ""                          # online, offline
    source: str = ""
    offset: float | None = None               # seconds to the domain controllers
    forward: str = ""                         # ok, missing, mismatch
    reverse: str = ""
    sudo_groups: list = field(default_factory=list)
    sudo_local: list = field(default_factory=list)


@dataclass
class Computer:
    name: str
    dns: str = ""
    enabled: bool = True
    os: str = ""
    pwd: datetime | None = None
    logon: datetime | None = None
    kvno: int | None = None
    ou: str = ""


@dataclass
class User:
    user: str
    enabled: bool = True
    logon: datetime | None = None


@dataclass
class Settings:
    organisation: str = "Your organisation"
    review: datetime = field(default_factory=datetime.now)
    join_roles: list = field(default_factory=lambda: ["server", "desktop", "laptop"])   # roles that must be joined to AD
    report_days: int = 2          # a host check older than this does not count
    seen_days: int = 7            # not seen by Landscape for this long
    stale_days: int = 90          # an AD account (computer or user) with no logon for this long
    machine_pwd_days: int = 60    # a machine account password older than this did not renew
    kerberos_skew: int = 300      # seconds; beyond this Kerberos refuses tickets
    warn_offset: int = 60         # seconds
    ntp_sources: list = field(default_factory=list)   # the time sources the organisation uses (names or prefixes); empty: not checked
    sudo_max: int = 15            # members of one group that grants sudo
    score_amber: float = 95.0
    score_red: float = 85.0
    previous_score: float | None = None
    owners: dict = field(default_factory=lambda: {"linux": "Linux team", "identity": "Identity team", "network": "Network team"})


@dataclass
class Data:
    hosts: list[Host]
    checks: dict                                  # short name -> Check
    computers: list[Computer] = field(default_factory=list)
    groups: dict = field(default_factory=dict)    # group (lower) -> set of accounts
    users: dict = field(default_factory=dict)     # account -> User
    settings: Settings = field(default_factory=Settings)
    sources: dict = field(default_factory=dict)


def _read(path: Path) -> list[dict]:
    raw = path.read_bytes()
    text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8-sig")
    head = text.splitlines()[0] if text else ""
    delim = ";" if head.count(";") > head.count(",") else ","
    return list(csv.DictReader(text.splitlines(), delimiter=delim))


def _rows(path: Path, aliases: dict) -> list[dict]:
    rows = _read(path)
    fields = list(rows[0].keys()) if rows else []
    lower = {_norm(f): f for f in fields if f}
    pick = {}
    for k, names in aliases.items():
        for n in names:
            if _norm(n) in lower:
                pick[k] = lower[_norm(n)]
                break
    return [{k: str(r.get(col) or "").strip() for k, col in pick.items()} for r in rows]


def _settings(path: Path) -> Settings:
    s = Settings()
    if not path.exists():
        return s
    for k, v in json.loads(path.read_text(encoding="utf-8")).items():
        if k == "review":
            s.review = parse_dt(v) or s.review
        elif k == "owners" and isinstance(v, dict):
            s.owners.update(v)
        elif hasattr(s, k):
            setattr(s, k, v)
    return s


def _state(v, ok: tuple, bad: tuple) -> str:
    t = _norm(v)
    if t in ok:
        return ok[0]
    for b in bad:
        if t.startswith(b):
            return b
    return t


def load(folder: Path) -> Data:
    folder = Path(folder)
    for name, hint in (("hosts.csv", "(the Linux inventory from Landscape or the CMDB)"), ("hostcheck.csv", "(collect-linux-ad-health.sh writes one row per host)")):
        if not (folder / name).exists():
            raise FileNotFoundError(f"{folder / name} not found: see docs/data-format.md {hint}")
    d = Data(hosts=[], checks={}, settings=_settings(folder / "settings.json"))
    for r in _rows(folder / "hosts.csv", HOST_ALIASES):
        if r.get("host"):
            m = r.get("managed", "yes")
            d.hosts.append(Host(r["host"], r.get("os", ""), _norm(r.get("role")) or "server", r.get("site", ""), r.get("owner", ""),
                                yes(m) if m else True, parse_dt(r.get("seen"))))
    for r in _rows(folder / "hostcheck.csv", CHECK_ALIASES):
        if not r.get("host"):
            continue
        kv, off = number(r.get("kvno")), number(r.get("offset"))
        c = Check(r["host"], parse_dt(r.get("collected")), r.get("realm", ""), yes(r.get("joined")), _norm(r.get("policy")),
                  [group(x) for x in items(r.get("permitted"))], _state(r.get("testjoin"), ("ok", "success", "0"), ("fail",)),
                  int(kv) if kv is not None else None, _state(r.get("sssd"), ("active", "running"), ("failed", "inactive")),
                  _state(r.get("online"), ("online",), ("offline",)), r.get("source", ""), off,
                  _state(r.get("forward"), ("ok",), ("missing", "mismatch")), _state(r.get("reverse"), ("ok",), ("missing", "mismatch")),
                  [group(x) for x in items(r.get("sudo_groups"))], [account(x) for x in items(r.get("sudo_local"))])
        old = d.checks.get(short(c.host))
        if not old or (c.collected or datetime.min) >= (old.collected or datetime.min):
            d.checks[short(c.host)] = c
    f = folder / "adcomputers.csv"
    if f.exists():
        for r in _rows(f, ADC_ALIASES):
            if r.get("name"):
                kv = number(r.get("kvno"))
                d.computers.append(Computer(r["name"], r.get("dns", ""), _norm(r.get("enabled")) not in ("no", "false", "0"), r.get("os", ""),
                                            parse_dt(r.get("pwd")), parse_dt(r.get("logon")), int(kv) if kv is not None else None, r.get("ou", "")))
    f = folder / "adgroups.csv"
    if f.exists():
        for r in _rows(f, GROUP_ALIASES):
            if r.get("group"):
                d.groups.setdefault(group(r["group"]), set())
                if r.get("member"):
                    d.groups[group(r["group"])].add(account(r["member"]))
    f = folder / "adusers.csv"
    if f.exists():
        for r in _rows(f, USER_ALIASES):
            if r.get("user"):
                d.users[account(r["user"])] = User(account(r["user"]), _norm(r.get("enabled")) not in ("no", "false", "0"), parse_dt(r.get("logon")))
    d.sources = {"hosts.csv": len(d.hosts), "hostcheck.csv": len(d.checks)}
    for name, n in (("adcomputers.csv", len(d.computers)), ("adgroups.csv", sum(len(v) for v in d.groups.values())), ("adusers.csv", len(d.users))):
        if (folder / name).exists():
            d.sources[name] = n
    return d
