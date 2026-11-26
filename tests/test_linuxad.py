import csv
import hashlib
import json
from pathlib import Path

from linuxad import simulate
from linuxad.checks import review
from linuxad.cli import OUTPUTS, run
from linuxad.model import account, group, load, short

HH = ["Host", "OS", "Role", "Site", "Owner", "Landscape", "LastSeen"]
CH = ["Host", "Collected", "Realm", "Joined", "LoginPolicy", "PermittedGroups", "TestJoin", "Kvno", "SSSD", "Online", "TimeSource", "Offset",
      "DNSForward", "DNSReverse", "SudoGroups", "LocalSudo"]
AH = ["Name", "DNSHostName", "Enabled", "OperatingSystem", "PasswordLastSet", "LastLogon", "Kvno", "OU"]
REVIEW = "2026-11-26 09:00:00"
NOW = "2026-11-26 08:00:00"


def host(name, role="server", site="DC", managed="yes", seen=NOW):
    return [name, "RHEL 9.4", role, site, "Linux team", managed, seen]


def check(name, joined="yes", policy="allow-permitted-logins", permitted="linux-login", testjoin="ok", kvno=3, sssd="active", online="online",
          source="dc01.corp.example", offset=0.2, forward="ok", reverse="ok", sudo="linux-admins", local="", collected=NOW):
    return [name, collected, "CORP.EXAMPLE", joined, policy, permitted, testjoin, kvno, sssd, online, source, offset, forward, reverse, sudo, local]


def comp(name, kvno=3, pwd="2026-11-10", logon="2026-11-25", enabled="yes", os="Red Hat Enterprise Linux 9.4"):
    return [name.upper()[:15], f"{name}.corp.example", enabled, os, pwd, logon, kvno, "OU=Linux,DC=corp,DC=example"]


def write(folder: Path, hosts, checks, computers=None, groups=None, users=None, settings=None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    files = [("hosts.csv", HH, hosts), ("hostcheck.csv", CH, checks)]
    files.append(("adcomputers.csv", AH, computers if computers is not None else [comp(h[0]) for h in hosts]))
    files.append(("adgroups.csv", ["Group", "Member"], groups if groups is not None else [["linux-admins", "ana.gil"], ["linux-login", "ana.gil"]]))
    files.append(("adusers.csv", ["User", "Enabled", "LastLogon"], users if users is not None else [["ana.gil", "yes", "2026-11-25"]]))
    for name, header, rows in files:
        with (folder / name).open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)
    (folder / "settings.json").write_text(json.dumps({"organisation": "Test", "review": REVIEW, "ntp_sources": ["dc0"], **(settings or {})}), encoding="utf-8")
    return folder


def found(folder: Path) -> dict:
    return {(f.code, f.subject): f for f in review(load(folder)).findings}


def test_names():
    assert short("CORP\\DC01$") == "dc01" and short("web-01.corp.example") == "web-01"
    assert account("CORP\\Ana.Gil") == "ana.gil" and account("ana.gil@corp.example") == "ana.gil"
    assert group("%linux-admins@corp.example") == "linux-admins" and group("%domain\\ users") == "domain users" and group("CORP\\Linux Admins") == "linux admins"


def test_clean_estate_is_green(tmp_path):
    d = write(tmp_path, [host("app-01"), host("ws-01", "desktop")], [check("app-01"), check("ws-01")])
    rv = review(load(d))
    assert rv.findings == [] and rv.score == 100.0 and rv.status == "GREEN"
    assert {x["status"] for x in rv.hosts} == {"ok"}


def test_not_joined_and_no_ad_object(tmp_path):
    d = write(tmp_path, [host("app-01"), host("app-02"), host("ws-09", "desktop")], [check("app-01"), check("app-02", joined="no"), check("ws-09", joined="no")],
              computers=[comp("ws-99")])
    f = found(d)
    assert f[("NOT-JOINED", "app-02")].severity == "RED" and f[("NOT-JOINED", "ws-09")].severity == "AMBER"
    assert ("NO-AD-OBJECT", "app-01") in f


def test_reporting_landscape_orphans_and_unknown(tmp_path):
    d = write(tmp_path, [host("app-01"), host("app-02", managed="no"), host("app-03", seen="2026-11-10")],
              [check("app-01"), check("app-02"), check("app-03", collected="2026-11-20 08:00:00")],
              computers=[comp("app-01"), comp("app-02"), comp("app-03"), comp("old-01", logon="2026-05-01"), comp("ml-gpu-01", logon="2026-11-24"),
                         comp("gone-01", logon="2025-01-01", enabled="no"), comp("win-01", os="Windows Server 2022", logon="2025-01-01")])
    f = found(d)
    assert "app-03" in f[("NOT-REPORTING", "Host checks")].text
    assert "app-02" in f[("UNMANAGED", "Landscape")].text and "app-03" in f[("UNMANAGED", "Landscape")].text
    assert "OLD-01" in f[("AD-ORPHAN", "Computer objects")].text and "GONE-01" not in f[("AD-ORPHAN", "Computer objects")].text
    assert "WIN-01" not in f[("AD-ORPHAN", "Computer objects")].text
    assert "ML-GPU-01" in f[("AD-UNKNOWN", "Computer objects")].text


def test_trust_broken_with_key_versions(tmp_path):
    d = write(tmp_path, [host("db-01"), host("db-02")], [check("db-01", testjoin="fail", kvno=3), check("db-02", kvno=4)],
              computers=[comp("db-01", kvno=5), comp("db-02", kvno=6)])
    f = found(d)
    assert "keytab key version 3, AD has 5" in f[("TRUST-BROKEN", "db-01")].text
    assert f[("KVNO-MISMATCH", "db-02")].severity == "RED"


def test_long_names_share_one_computer_account(tmp_path):
    a, b = "analytics-worker-01", "analytics-worker-02"
    d = write(tmp_path, [host(a), host(b)], [check(a, testjoin="fail", kvno=7), check(b, kvno=8)], computers=[comp(b, kvno=8)])
    rv = review(load(d))
    f = {(x.code, x.subject): x for x in rv.findings}
    assert ("SHARED-ACCOUNT", "ANALYTICS-WORKE") in f and a in f[("SHARED-ACCOUNT", "ANALYTICS-WORKE")].text
    assert not [x for x in rv.findings if x.code in ("AD-ORPHAN", "AD-UNKNOWN", "NO-AD-OBJECT")]


def test_old_machine_password(tmp_path):
    d = write(tmp_path, [host("lt-01", "laptop"), host("lt-02", "laptop")], [check("lt-01"), check("lt-02")],
              computers=[comp("lt-01", pwd="2026-08-01"), comp("lt-02", pwd="2026-11-01")])
    t = found(d)[("MACHINE-PWD-OLD", "Machine passwords")].text
    assert "lt-01 (117 days)" in t and "lt-02" not in t


def test_sssd_down_offline_time_and_dns(tmp_path):
    names = ["mon-02", "ws-03", "ws-04", "sftp-01", "web-02", "app-07", "lt-07"]
    d = write(tmp_path, [host(n, "desktop" if n.startswith("ws") else "server", "Bilbao" if n.startswith("ws") else "DC") for n in names],
              [check("mon-02", sssd="failed", online=""), check("ws-03", online="offline"), check("ws-04", online="offline"),
               check("sftp-01", source="2.pool.ntp.org", offset=412.6), check("web-02", source="dc01", offset=-74.2), check("app-07", reverse="missing"),
               check("lt-07", forward="mismatch")])
    f = found(d)
    assert f[("SSSD-DOWN", "mon-02")].severity == "RED"
    assert "2 at Bilbao" in f[("SSSD-OFFLINE", "SSSD offline")].text
    assert f[("TIME-SKEW", "sftp-01")].severity == "RED" and "413 s ahead" in f[("TIME-SKEW", "sftp-01")].text
    assert f[("TIME-SKEW", "web-02")].severity == "AMBER" and "behind" in f[("TIME-SKEW", "web-02")].text
    assert "sftp-01 (2.pool.ntp.org)" in f[("TIME-SOURCE", "Time sources")].text
    assert "app-07" in f[("DNS-PTR", "Reverse DNS")].text and ("DNS-FORWARD", "lt-07") in f


def test_open_logins_and_broad_sudo(tmp_path):
    big = [["eng-sudo", f"user{i:02d}"] for i in range(20)]
    d = write(tmp_path, [host("build-01"), host("ws-01", "desktop")],
              [check("build-01", policy="allow-realm-logins", permitted="", sudo="linux-admins;%domain\\ users"), check("ws-01", sudo="eng-sudo")],
              groups=[["linux-admins", "ana.gil"], ["linux-login", "ana.gil"]] + big)
    f = found(d)
    assert f[("ACCESS-OPEN", "build-01")].severity == "RED"
    assert f[("SUDO-BROAD", "domain users")].text.startswith("Every domain account is root")
    assert "20 accounts are root" in f[("SUDO-BROAD", "eng-sudo")].text


def test_stale_sudo_members_and_local_sudoers(tmp_path):
    d = write(tmp_path, [host("app-01")], [check("app-01", local="CORP\\jvidal;contractor1")],
              groups=[["linux-admins", m] for m in ("ana.gil", "old.admin", "idle.admin")] + [["linux-login", "ana.gil"]],
              users=[["ana.gil", "yes", "2026-11-25"], ["old.admin", "no", "2026-06-01"], ["idle.admin", "yes", "2026-07-01"]])
    f = found(d)
    stale = f[("SUDO-STALE", "linux-admins")].text
    assert "old.admin (disabled)" in stale and "idle.admin (no logon for 148 days)" in stale and "ana.gil" not in stale
    assert "app-01 (jvidal, contractor1)" in f[("SUDO-LOCAL", "Local sudoers")].text


def test_status_broken_attention_ok_and_score(tmp_path):
    d = write(tmp_path, [host("a"), host("b"), host("c"), host("d")],
              [check("a"), check("b", testjoin="fail"), check("c", local="jvidal"), check("d")])
    rv = review(load(d))
    st = {x["host"]: x["status"] for x in rv.hosts}
    assert st == {"a": "ok", "b": "broken", "c": "attention", "d": "ok"}
    assert rv.score == 75.0 and rv.status == "RED"


def test_other_column_names_semicolons_and_missing_files(tmp_path):
    (tmp_path / "hosts.csv").write_text("Hostname;Type;Location\napp-01.corp.example;server;DC\n", encoding="utf-8")
    (tmp_path / "hostcheck.csv").write_text("Hostname;Time;Configured;adcli testjoin;SssdService;Domain status\napp-01;2026-11-26T08:00:00Z;kerberos-member;ok;running;Online\n",
                                            encoding="utf-8")
    (tmp_path / "settings.json").write_text(json.dumps({"review": REVIEW}), encoding="utf-8")
    d = load(tmp_path)
    c = d.checks["app-01"]
    assert c.joined and c.testjoin == "ok" and c.sssd == "active" and c.online == "online"
    assert review(d).findings == []
    (tmp_path / "hostcheck.csv").unlink()
    try:
        load(tmp_path)
        assert False
    except FileNotFoundError as exc:
        assert "hostcheck.csv" in str(exc)


def test_newest_check_wins(tmp_path):
    d = write(tmp_path, [host("app-01")], [check("app-01", sssd="failed", collected="2026-11-25 08:00:00"), check("app-01.corp.example")])
    assert load(d).checks["app-01"].sssd == "active"


def test_demo_end_to_end(tmp_path):
    sm = run(simulate.write(tmp_path / "data"), tmp_path / "out")
    for name in OUTPUTS:
        assert (tmp_path / "out" / name).exists()
    assert sm["status"] == "RED" and sm["score"] == 78.7 and (sm["ok"], sm["hosts"], sm["broken"], sm["attention"]) == (70, 89, 19, 20)
    assert (sm["orphans"], sm["red"], sm["amber"], sm["decisions"]) == (13, 11, 13, 6)
    pack = (tmp_path / "out" / "linux-ad-pack.md").read_text(encoding="utf-8")
    assert "ANALYTICS-WORKE" in pack and "sftp-dmz-01" in pack


def test_demo_is_deterministic(tmp_path):
    a, b = simulate.write(tmp_path / "a"), simulate.write(tmp_path / "b")
    for f in sorted(a.iterdir()):
        assert hashlib.sha256(f.read_bytes()).digest() == hashlib.sha256((b / f.name).read_bytes()).digest(), f.name
