"""The review. First the inventory against Active Directory: hosts that should be joined and are not, hosts that do not
report, hosts Landscape has lost, Linux computer objects nobody owns and joined hosts the inventory does not know. Then
the trust of each host: a failed test join, a keytab whose key version no longer matches the computer object, two hosts
sharing one computer account, machine passwords that stopped renewing. Then what domain logins depend on: SSSD, the time
offset to the domain controllers, the time source and DNS. Then who can get in and who is root: hosts open to every domain
user, sudo through Domain Users or a group that is too big, sudo groups with disabled or idle accounts, and local sudoers.
Each finding has a severity, an owner and a due date; a health score; decisions."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta

from .model import OPEN_POLICIES, Data, short

AREAS = {"inventory": "Inventory and AD objects", "trust": "Domain trust", "logins": "SSSD, time and DNS", "access": "Logins and sudo"}
SEV = {"RED": 0, "AMBER": 1}
BROAD = ("domain users", "authenticated users", "everyone")


@dataclass
class Finding:
    code: str
    severity: str
    area: str
    subject: str
    text: str
    owner: str = ""
    due: datetime | None = None
    action: str = ""


@dataclass
class Review:
    findings: list[Finding] = field(default_factory=list)
    hosts: list[dict] = field(default_factory=list)
    sudo: list[dict] = field(default_factory=list)
    orphans: list[dict] = field(default_factory=list)
    sites: list[dict] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    score: float = 0.0
    status: str = "GREEN"


def pl(n: int, word: str, plural: str | None = None) -> str:
    return f"{n:g} {word if n == 1 else plural or word + 's'}"


def _list(xs, n: int = 6) -> str:
    xs = list(xs)
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")


def _days(a: datetime, b: datetime | None) -> int | None:
    return None if b is None else (a - b).days


def review(d: Data) -> Review:
    s, own = d.settings, d.settings.owners
    rv = Review()
    today = s.review.date()
    sev_role = lambda h, red=True: "RED" if red and h.role == "server" else "AMBER"     # noqa: E731

    def add(f: Finding):
        f.due = f.due or datetime.combine(today + timedelta(days=7 if f.severity == "RED" else 28), time(17, 0))
        rv.findings.append(f)

    adc = defaultdict(list)                    # short name -> computer objects
    for c in d.computers:
        adc[short(c.name)].append(c)
        if c.dns and short(c.dns) != short(c.name):
            adc[short(c.dns)].append(c)
    inv = {short(h.host): h for h in d.hosts}

    def objs_for(k: str) -> list:
        """The computer objects of a host: by name, by DNS name, or by the 15-character name the join gives a longer host name."""
        return adc.get(k) or adc.get(k[:15]) or []
    matched = {id(c) for k in inv for c in objs_for(k)}
    scope = [h for h in d.hosts if h.role in s.join_roles]
    issues = defaultdict(list)                 # short name -> codes

    def flag(h, code):
        issues[short(h.host)].append(code)

    # --- inventory: reporting, Landscape, joined, AD object
    silent, lost, unjoined = [], [], []
    for h in scope:
        k = short(h.host)
        c = d.checks.get(k)
        if not c or not c.collected or (s.review - c.collected).days > s.report_days:
            silent.append(h)
            flag(h, "NOT-REPORTING")
        if not h.managed or (h.seen and (s.review - h.seen).days > s.seen_days):
            lost.append(h)
            flag(h, "UNMANAGED")
        if c and not c.joined:
            unjoined.append(h)
            flag(h, "NOT-JOINED")
            add(Finding("NOT-JOINED", sev_role(h), "inventory", h.host,
                        f"This {h.role}{f' ({h.site})' if h.site else ''} is not joined to the domain: domain users cannot sign in and it is outside AD policy",
                        own["linux"], None, "Join it with realm join to the right OU, or record why it stays out"))
        elif c and c.joined and d.computers and not objs_for(k):
            flag(h, "NO-AD-OBJECT")
            add(Finding("NO-AD-OBJECT", "RED", "inventory", h.host,
                        f"Says it is joined to {c.realm or 'the realm'}, but there is no computer object for it in AD: it was deleted or the host was renamed",
                        own["identity"], None, "Leave the realm on the host and join it again; find out who deleted the object"))
    if silent:
        add(Finding("NOT-REPORTING", "AMBER", "inventory", "Host checks",
                    f"{pl(len(silent), 'host')} sent no check in the last {s.report_days} days, so nothing below covers them: " + _list(h.host for h in silent),
                    own["linux"], None, "Run the collector on them (Landscape script or SSH) and find why it did not run"))
    if lost:
        add(Finding("UNMANAGED", "AMBER", "inventory", "Landscape",
                    f"{pl(len(lost), 'host')} not registered in Landscape or not seen for more than {s.seen_days} days: " + _list(h.host for h in lost),
                    own["linux"], None, "Register them again, or retire them from the inventory and AD"))
    linux_ad = [c for c in d.computers if any(w in c.os.lower() for w in ("linux", "ubuntu", "red hat", "rhel", "suse", "debian", "rocky", "alma", "centos"))
                or (not c.os and short(c.name) in inv)]
    orphan, unknown = [], []
    for c in linux_ad:
        if id(c) in matched or not c.enabled:
            continue
        age = _days(s.review, c.logon)
        row = {"name": c.name, "os": c.os, "enabled": "yes", "last_logon": c.logon.strftime("%Y-%m-%d") if c.logon else "", "days": age, "ou": c.ou}
        if age is None or age > s.stale_days:
            orphan.append(row)
            row["finding"] = "AD-ORPHAN"
        else:
            unknown.append(row)
            row["finding"] = "AD-UNKNOWN"
        rv.orphans.append(row)
    if orphan:
        add(Finding("AD-ORPHAN", "AMBER", "inventory", "Computer objects",
                    f"{pl(len(orphan), 'enabled Linux computer object')} in AD with no host in the inventory and no logon for {s.stale_days} days: "
                    + _list(x["name"] for x in orphan), own["identity"], None, "Disable them now and delete them after the agreed wait"))
    if unknown:
        add(Finding("AD-UNKNOWN", "AMBER", "inventory", "Computer objects",
                    f"{pl(len(unknown), 'Linux computer object')} signed in to the domain recently but the inventory does not know them: "
                    + _list(x["name"] for x in unknown), own["linux"], None, "Find them, add them to Landscape and the inventory, or leave the realm"))

    # --- trust: test join, keytab version, shared accounts, machine password
    oldpwd = []
    by_obj = defaultdict(list)
    for h in scope:
        k, c = short(h.host), d.checks.get(short(h.host))
        if not c or not c.joined:
            continue
        objs = objs_for(k)
        if objs:
            by_obj[objs[0].name.lower()].append(h)
        ad_kvno = objs[0].kvno if objs else None
        if c.testjoin == "fail":
            flag(h, "TRUST-BROKEN")
            why = f" (keytab key version {c.kvno}, AD has {ad_kvno})" if c.kvno is not None and ad_kvno is not None and c.kvno != ad_kvno else ""
            add(Finding("TRUST-BROKEN", sev_role(h), "trust", h.host,
                        f"adcli testjoin fails{why}: domain logins and Kerberos tickets fail as soon as the cache runs out", own["linux"], None,
                        "Leave and join the realm again (or reset the machine password with adcli), then check that a domain user can sign in"))
        elif c.kvno is not None and ad_kvno is not None and c.kvno != ad_kvno:
            flag(h, "KVNO-MISMATCH")
            add(Finding("KVNO-MISMATCH", sev_role(h), "trust", h.host,
                        f"Keytab key version {c.kvno}, AD computer object {ad_kvno}: another machine reset this account, or the keytab is a copy",
                        own["linux"], None, "Find what changed the account (a clone, a rejoin elsewhere), then rejoin this host"))
        pwd_age = _days(s.review, objs[0].pwd) if objs else None
        if pwd_age is not None and pwd_age > s.machine_pwd_days:
            oldpwd.append((h, pwd_age))
            flag(h, "MACHINE-PWD-OLD")
    for name, hs in by_obj.items():
        if len(hs) > 1:
            for h in hs:
                flag(h, "SHARED-ACCOUNT")
            add(Finding("SHARED-ACCOUNT", "RED", "trust", name.upper(),
                        f"{pl(len(hs), 'host')} use the same computer account ({_list(h.host for h in hs)}): each time one renews the password or rejoins, the others lose the trust",
                        own["linux"], None, "Give each host its own name and computer object (clones need a new hostname before the join)"))
    if oldpwd:
        add(Finding("MACHINE-PWD-OLD", "AMBER", "trust", "Machine passwords",
                    f"{pl(len(oldpwd), 'host')} with a machine account password older than {s.machine_pwd_days} days, so the automatic renewal is not working: "
                    + _list(f"{h.host} ({a} days)" for h, a in sorted(oldpwd, key=lambda x: -x[1])), own["linux"], None,
                    "Check that SSSD can renew it (ad_maximum_machine_account_password_age, the host reaching a DC); renew with adcli update"))

    # --- what logins depend on: SSSD, time, DNS
    badsrc, noptr, offline = [], [], []
    for h in scope:
        c = d.checks.get(short(h.host))
        if not c or not c.joined:
            continue
        if c.sssd and c.sssd != "active":
            flag(h, "SSSD-DOWN")
            add(Finding("SSSD-DOWN", sev_role(h), "logins", h.host, f"SSSD is {c.sssd}: no domain user can sign in, cached or not", own["linux"], None,
                        "Read journalctl -u sssd, fix the configuration and start it"))
        elif c.online == "offline":
            flag(h, "SSSD-OFFLINE")
            offline.append(h)
        if c.offset is not None and abs(c.offset) > s.warn_offset:
            flag(h, "TIME-SKEW")
            red = abs(c.offset) > s.kerberos_skew
            add(Finding("TIME-SKEW", "RED" if red else "AMBER", "logins", h.host,
                        f"{abs(c.offset):.0f} s {'ahead of' if c.offset > 0 else 'behind'} the domain controllers (source {c.source or 'unknown'})"
                        + (f": past the {s.kerberos_skew} s Kerberos allows, so tickets are refused" if red else f", limit {s.warn_offset} s"),
                        own["linux"], datetime.combine(today, time(17, 0)) if red else None, "Point chrony at the domain controllers or the agreed NTP servers and check the offset"))
        if s.ntp_sources and c.source and not any(c.source.lower().startswith(x.lower()) for x in s.ntp_sources):
            badsrc.append((h, c.source))
            flag(h, "TIME-SOURCE")
        if c.forward in ("missing", "mismatch"):
            flag(h, "DNS-FORWARD")
            add(Finding("DNS-FORWARD", "AMBER", "logins", h.host, f"The host's name in DNS is {c.forward}: Kerberos and the join depend on it",
                        own["network"], None, "Fix the A record (or let SSSD update it with dyndns_update)"))
        if c.reverse in ("missing", "mismatch"):
            noptr.append((h, c.reverse))
            flag(h, "DNS-PTR")
    if offline:
        sites = Counter(h.site or "no site" for h in offline)
        add(Finding("SSSD-OFFLINE", "AMBER", "logins", "SSSD offline",
                    f"{pl(len(offline), 'host')} where SSSD runs but cannot reach the domain ("
                    + ", ".join(f"{n} at {x}" for x, n in sites.most_common()) + "): " + _list(h.host for h in offline) + ". Only users with cached credentials get in, and group changes do not arrive"
                    , own["network"], None,
                    "Check which domain controllers they find with sssctl domain-status, and the DNS SRV records for their site"))
    if badsrc:
        add(Finding("TIME-SOURCE", "AMBER", "logins", "Time sources",
                    f"{pl(len(badsrc), 'host')} take their time from a source outside the agreed list: " + _list(f"{h.host} ({x})" for h, x in badsrc),
                    own["linux"], None, "Point them at the domain controllers or the agreed NTP servers"))
    if noptr:
        add(Finding("DNS-PTR", "AMBER", "logins", "Reverse DNS",
                    f"{pl(len(noptr), 'host')} with no matching reverse record (PTR), which breaks some Kerberos and SSH checks: " + _list(h.host for h, _ in noptr),
                    own["network"], None, "Add the PTR records, or let SSSD update them"))

    # --- logins and sudo
    users = d.users
    sudo_hosts = defaultdict(list)
    local = []
    for h in scope:
        c = d.checks.get(short(h.host))
        if not c or not c.joined:
            continue
        if c.policy in OPEN_POLICIES or (c.policy == "allow-permitted-logins" and not c.permitted):
            flag(h, "ACCESS-OPEN")
            add(Finding("ACCESS-OPEN", sev_role(h), "access", h.host,
                        f"Login policy {c.policy}: every account in the domain can sign in to this {h.role}", own["linux"], None,
                        "Limit logins to the groups that need it with realm permit -g (or simple_allow_groups)"))
        for g in c.sudo_groups:
            sudo_hosts[g].append(h)
        if c.sudo_local:
            local.append((h, c.sudo_local))
            flag(h, "SUDO-LOCAL")
    for g, hs in sorted(sudo_hosts.items()):
        members = d.groups.get(g)
        stale = []
        if members is not None:
            for m in sorted(members):
                u = users.get(m)
                if u and (not u.enabled or (u.logon and (s.review - u.logon).days > s.stale_days)):
                    stale.append(f"{m} ({'disabled' if not u.enabled else f'no logon for {(s.review - u.logon).days} days'})")
        broad = g in BROAD or (members is not None and len(members) > s.sudo_max)
        rv.sudo.append({"group": g, "hosts": len(hs), "members": "" if members is None else len(members), "stale": len(stale),
                        "host_names": "; ".join(h.host for h in hs), "status": "broad" if broad else "stale" if stale else "ok"})
        if broad:
            for h in hs:
                flag(h, "SUDO-BROAD")
            add(Finding("SUDO-BROAD", "RED", "access", g,
                        (f"Every domain account is root through sudo on {pl(len(hs), 'host')}" if g in BROAD else
                         f"{len(members)} accounts are root through sudo on {pl(len(hs), 'host')}, more than the {s.sudo_max} agreed") + ": " + _list(h.host for h in hs),
                        own["identity"], None, "Replace it with a small group per team or service, with an owner, and remove the entry from sudoers"))
        if stale:
            add(Finding("SUDO-STALE", "AMBER", "access", g,
                        f"{pl(len(stale), 'member')} of a group that grants sudo on {pl(len(hs), 'host')} are disabled or idle: " + _list(stale),
                        own["identity"], None, "Remove them from the group and review the group every quarter"))
    if local:
        add(Finding("SUDO-LOCAL", "AMBER", "access", "Local sudoers",
                    f"{pl(len(local), 'host')} give sudo to named local users outside AD, which no leaver process reaches: "
                    + _list(f"{h.host} ({', '.join(u)})" for h, u in local), own["linux"], None, "Move them to an AD group, or remove them"))

    # --- per host table, sites and score
    healthy = 0
    for h in d.hosts:
        k = short(h.host)
        c = d.checks.get(k)
        codes = sorted(set(issues.get(k, [])))
        bad = [x for x in codes if x in ("NOT-REPORTING", "NOT-JOINED", "NO-AD-OBJECT", "TRUST-BROKEN", "KVNO-MISMATCH", "SHARED-ACCOUNT", "SSSD-DOWN",
                                         "SSSD-OFFLINE", "TIME-SKEW", "DNS-FORWARD")]
        ok = h.role in s.join_roles and not bad
        healthy += ok
        status = "broken" if bad else "attention" if codes else "ok"
        objs = objs_for(k)
        rv.hosts.append({"host": h.host, "role": h.role, "os": h.os, "site": h.site, "owner": h.owner, "realm": c.realm if c else "",
                         "joined": ("yes" if c.joined else "no") if c else "", "trust": c.testjoin if c else "", "kvno": "" if not c or c.kvno is None else c.kvno,
                         "ad_kvno": objs[0].kvno if objs and objs[0].kvno is not None else "", "sssd": f"{c.sssd} {c.online}".strip() if c else "",
                         "offset": "" if not c or c.offset is None else c.offset, "time_source": c.source if c else "",
                         "login_policy": c.policy if c else "", "sudo_groups": "; ".join(c.sudo_groups) if c else "",
                         "status": status, "findings": " ".join(codes)})
    per = defaultdict(lambda: Counter())
    for x in rv.hosts:
        if x["role"] in s.join_roles:
            per[x["site"] or "—"][x["status"]] += 1
    for site, cnt in sorted(per.items()):
        n = sum(cnt.values())
        rv.sites.append({"site": site, "hosts": n, "ok": cnt["ok"], "attention": cnt["attention"], "broken": cnt["broken"],
                         "healthy": round(100 * (cnt["ok"] + cnt["attention"]) / n, 1) if n else 100.0})
    rv.score = round(100 * healthy / len(scope), 1) if scope else 100.0

    # --- decisions
    def dec(t, detail, owner, due):
        rv.decisions.append({"decision": t, "detail": detail, "owner": owner, "due": due})
    soon = datetime.combine(today + timedelta(days=7), time(17, 0))
    trust = [f for f in rv.findings if f.code in ("TRUST-BROKEN", "KVNO-MISMATCH", "SHARED-ACCOUNT", "NO-AD-OBJECT")]
    if trust:
        dec("Repair the domain trust and give each host its own computer account",
            _list(sorted({f.subject for f in trust})), own["linux"], soon)
    skew = [f for f in rv.findings if f.code in ("TIME-SKEW", "TIME-SOURCE")]
    if skew:
        dec("Point every Linux host at the domain controllers or the agreed NTP servers", _list(sorted({f.subject for f in skew if f.code == "TIME-SKEW"} |
            {h.host for h, _ in badsrc})), own["linux"], datetime.combine(today, time(17, 0)) if any(f.severity == "RED" for f in skew) else soon)
    acc = [f for f in rv.findings if f.code in ("SUDO-BROAD", "ACCESS-OPEN")]
    if acc:
        dec("Close logins and root to the whole domain", _list(sorted({f.subject for f in acc})), own["identity"], soon)
    grp = [f for f in rv.findings if f.code in ("SUDO-STALE", "SUDO-LOCAL")]
    if grp:
        dec("Clean up who has sudo: stale group members and local sudoers", _list(sorted({f.subject for f in grp})), own["identity"], soon + timedelta(days=14))
    inv_f = [f for f in rv.findings if f.code in ("AD-ORPHAN", "AD-UNKNOWN", "UNMANAGED", "NOT-REPORTING", "NOT-JOINED")]
    if inv_f:
        cnt = Counter(f.code for f in inv_f)
        parts = [(cnt["NOT-JOINED"], "not joined"), (len(silent), "not reporting"), (len(lost), "lost by Landscape"),
                 (len(orphan), "orphan computer objects"), (len(unknown), "computer objects the inventory does not know")]
        dec("Make the inventory, Landscape and AD agree", ", ".join(f"{n} {t}" for n, t in parts if n), own["linux"], soon + timedelta(days=21))
    dns = [f for f in rv.findings if f.code in ("DNS-PTR", "DNS-FORWARD", "SSSD-OFFLINE")]
    if dns:
        dec("Fix DNS for the Linux hosts: A and PTR records and the SRV records SSSD looks for", _list(sorted({f.subject for f in dns})),
            own["network"], soon + timedelta(days=14))

    red = any(f.severity == "RED" for f in rv.findings)
    amber = any(f.severity == "AMBER" for f in rv.findings)
    rv.status = "RED" if red or rv.score < s.score_red else "AMBER" if amber or rv.score < s.score_amber else "GREEN"
    rv.findings.sort(key=lambda f: (SEV[f.severity], list(AREAS).index(f.area), f.code, f.subject))
    return rv


def summary(d: Data, rv: Review) -> dict:
    st = Counter(x["status"] for x in rv.hosts if x["role"] in d.settings.join_roles)
    return {"status": rv.status, "score": rv.score, "previous": d.settings.previous_score, "hosts": sum(st.values()), "ok": st["ok"] + st["attention"],
            "broken": st["broken"], "attention": st["attention"], "orphans": len(rv.orphans),
            "red": sum(1 for f in rv.findings if f.severity == "RED"), "amber": sum(1 for f in rv.findings if f.severity == "AMBER"),
            "decisions": len(rv.decisions)}
