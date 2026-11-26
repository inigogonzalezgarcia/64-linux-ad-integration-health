"""Outputs: report.html (score and tiles, decisions, every finding by area, sites, every host, sudo groups and AD objects
with no host), linux-ad-pack.md (one page for the infrastructure review) and the CSVs: hosts-review, sudo-groups,
ad-orphans, findings and actions."""
from __future__ import annotations

import csv
import html
from pathlib import Path

from .checks import AREAS, Review, pl, summary
from .model import FILES, Data

e = html.escape


def write_csv(path: Path, rows: list[dict], header: list[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=header, lineterminator="\n", extrasaction="ignore")
        w.writeheader()
        w.writerows([{k: ("" if r.get(k) is None else r.get(k)) for k in header} for r in rows])


def _when(x) -> str:
    return "" if not x else f"{x:%a %d %b %Y}"


def write_findings(rv: Review, path: Path) -> None:
    write_csv(path, [{"severity": f.severity, "area": AREAS[f.area], "code": f.code, "subject": f.subject, "finding": f.text, "owner": f.owner,
                      "due": f.due.strftime("%Y-%m-%d") if f.due else "", "action": f.action} for f in rv.findings],
              ["severity", "area", "code", "subject", "finding", "owner", "due", "action"])


def write_actions(rv: Review, path: Path) -> None:
    write_csv(path, [{"ref": f"A{n:03d}", "severity": f.severity, "action": f.action, "subject": f.subject, "owner": f.owner,
                      "due": f.due.strftime("%Y-%m-%d") if f.due else "", "done": ""} for n, f in enumerate(rv.findings, 1)],
              ["ref", "severity", "action", "subject", "owner", "due", "done"])


def _trend(d: Data, rv: Review) -> str:
    p = d.settings.previous_score
    if p is None:
        return ""
    diff = round(rv.score - p, 1)
    return f"{'+' if diff >= 0 else ''}{diff} points on the last review ({p} %)"


def pack_md(d: Data, rv: Review, title: str) -> str:
    sm = summary(d, rv)
    out = [f"# {title}", "", f"Review of {d.settings.review:%a %d %b %Y} · {sm['hosts']} Linux hosts that should be joined to the domain", "",
           f"**Result: {rv.status}** · hosts where domain logins work **{rv.score} %** ({sm['ok']} of {sm['hosts']})"
           + (f" · {_trend(d, rv)}" if _trend(d, rv) else ""), "", "## Decisions", ""]
    out += [f"{n}. **{x['decision']}** — {x['detail']} · {x['owner']} · by {_when(x['due'])}" for n, x in enumerate(rv.decisions, 1)] or ["None this time."]
    out += ["", "## Red findings", ""]
    out += [f"- **{f.code}** · {f.subject}: {f.text} → {f.action} · {f.owner}" for f in rv.findings if f.severity == "RED"] or ["None."]
    out += ["", "## Headlines", "",
            f"- {pl(sm['broken'], 'host')} where domain logins are broken or about to break; {sm['attention']} more work but need attention.",
            f"- {pl(sm['orphans'], 'Linux computer object')} in AD with no host in the inventory.",
            f"- {sm['red']} red and {sm['amber']} amber findings, {pl(sm['decisions'], 'decision')}.",
            "", "## Sites", "", "| Site | Hosts | OK | Attention | Broken | Logins work |", "|---|---:|---:|---:|---:|---:|"]
    out += [f"| {x['site']} | {x['hosts']} | {x['ok']} | {x['attention']} | {x['broken']} | {x['healthy']} % |" for x in rv.sites]
    out += ["", "## Groups that grant sudo", "", "| Group | Hosts | Members | Disabled or idle | Status |", "|---|---:|---:|---:|---|"]
    out += [f"| {x['group']} | {x['hosts']} | {x['members']} | {x['stale']} | {x['status']} |" for x in rv.sudo] or ["| — | | | | |"]
    out += ["", "## Sources", ""] + [f"- {FILES[k]} ({k}): {v} rows" for k, v in d.sources.items()]
    out += ["", "## Notes", "", "- A host counts as healthy when it reported, is joined, its trust and keytab are good, SSSD is online, its clock is within the limit and its name resolves.",
            "- The limits, the agreed time sources and the owners are this organisation's own policy (settings.json).",
            "- Every host: hosts-review.csv; every finding and action: findings.csv and actions.csv.", ""]
    return "\n".join(out)


CSS = """
:root{--bg:#f2eee6;--card:#fbf8f3;--ink:#0e1a24;--muted:#5d6670;--line:#e2dccf;--ok:#1e7a4c;--warn:#a46200;--bad:#b42318;--track:#e8e2d6}
@media (prefers-color-scheme:dark){:root{--bg:#0e1a24;--card:#142331;--ink:#f2eee6;--muted:#a9b3bb;--line:#24364a;--ok:#4cc38a;
--warn:#f0a83a;--bad:#f2685c;--track:#2b333b}}
*{box-sizing:border-box}body{border-top:4px solid #c4672b}h1{font-weight:800;letter-spacing:-.025em;text-transform:uppercase;line-height:1.05}h1::before{content:"IGG · IT Ops toolkit";display:block;font:600 11px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase;color:#c4672b;margin-bottom:10px}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 18px 60px}h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:34px 0 12px}
.muted{color:var(--muted)}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:20px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}.tile b{display:block;font-size:24px;white-space:nowrap}
.overall{display:inline-block;margin-top:14px;padding:6px 14px;border-radius:99px;font-weight:700;border:2px solid currentColor}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}tr:last-child td{border-bottom:0}.wrap{overflow-x:auto}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.pill{display:inline-block;white-space:nowrap;padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600;border:1px solid currentColor}
.red{color:var(--bad)}.amber{color:var(--warn)}.green{color:var(--ok)}.grey{color:var(--muted)}td.fix{font-size:13px;color:var(--muted);min-width:200px;max-width:340px}
.bar{display:inline-block;width:90px;height:8px;border-radius:4px;background:var(--track);vertical-align:middle;margin-right:8px;overflow:hidden}
.code{white-space:nowrap;font-size:13px}.subj{min-width:120px;overflow-wrap:normal}.bar i{display:block;height:100%}.brk{overflow-wrap:anywhere;word-break:break-word}footer{margin-top:40px;font-size:13px}
"""
COLOUR = {"RED": "red", "AMBER": "amber", "ok": "green", "attention": "amber", "broken": "red", "broad": "red", "stale": "amber",
          "AD-ORPHAN": "amber", "AD-UNKNOWN": "amber"}


def _pill(x: str) -> str:
    return f"<span class='pill {COLOUR.get(x, 'grey')}'>{e(x)}</span>"


def _table(head: list[str], rows: list[str], empty: str = "Nothing to show.") -> str:
    if not rows:
        rows = [f"<tr><td colspan='{len(head)}'>{e(empty)}</td></tr>"]
    return "<div class='wrap'><table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>" + "".join(rows) + "</table></div>"


def _bar(score: float, s) -> str:
    cls = "ok" if score >= s.score_amber else "warn" if score >= s.score_red else "bad"
    return f"<span class='bar'><i style='width:{max(0, min(100, score)):.0f}%;background:var(--{cls})'></i></span>{score} %"


def render_html(d: Data, rv: Review, title: str) -> str:
    s, sm = d.settings, summary(d, rv)
    h = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>{e(title)}</title><style>{CSS}</style></head><body><main>",
         f"<h1>{e(title)}</h1><p class='muted'>Review of {s.review:%a %d %b %Y %H:%M} · " + ", ".join(f"{FILES[k]} ({v})" for k, v in d.sources.items()) + "</p>",
         f"<span class='overall {rv.status.lower()}'>{rv.status} · domain logins work on {rv.score} % of Linux hosts</span>"
         + (f" <span class='muted'>{e(_trend(d, rv))}</span>" if _trend(d, rv) else ""), "<div class='tiles'>"]
    tiles = [("Logins work", f"{sm['ok']} of {sm['hosts']}"), ("Broken", sm["broken"]), ("Work, need attention", sm["attention"]),
             ("AD objects with no host", sm["orphans"]), ("Red findings", sm["red"]), ("Amber findings", sm["amber"]), ("Decisions", sm["decisions"])]
    h += [f"<div class='tile'><span class='muted'>{e(k)}</span><b>{e(str(v))}</b></div>" for k, v in tiles] + ["</div>"]
    h.append("<h2>Decisions</h2>")
    h.append(_table(["Decision", "Detail", "Owner", "Due"], [f"<tr><td><b>{e(x['decision'])}</b></td><td class='brk'>{e(x['detail'])}</td>"
                    f"<td>{e(x['owner'])}</td><td class='num'>{e(_when(x['due']))}</td></tr>" for x in rv.decisions], "No decisions this time."))
    for area, label in AREAS.items():
        fs = [f for f in rv.findings if f.area == area]
        h.append(f"<h2>{e(label)} <span class='muted'>({len(fs)})</span></h2>")
        h.append(_table(["", "Code", "Subject", "Finding", "Action", "Owner", "Due"], [f"<tr><td>{_pill(f.severity)}</td><td class='code'>{e(f.code)}</td>"
                        f"<td class='subj'><b>{e(f.subject)}</b></td><td class='brk'>{e(f.text)}</td><td class='fix'>{e(f.action)}</td><td>{e(f.owner)}</td>"
                        f"<td class='num'>{e(_when(f.due))}</td></tr>" for f in fs], "Nothing to report."))
    h.append("<h2>Sites</h2>")
    h.append(_table(["Site", "Hosts", "OK", "Attention", "Broken", "Logins work"], [f"<tr><td><b>{e(x['site'])}</b></td><td class='num'>{x['hosts']}</td>"
                    f"<td class='num'>{x['ok']}</td><td class='num'>{x['attention']}</td><td class='num'>{x['broken']}</td><td class='code'>{_bar(x['healthy'], s)}</td></tr>"
                    for x in rv.sites]))
    order = {"broken": 0, "attention": 1, "ok": 2}
    h.append("<h2>Hosts</h2>")
    h.append(_table(["Host", "Role", "Site", "Joined", "Trust", "Keytab / AD", "SSSD", "Offset", "Status", "Findings"],
                    [f"<tr><td><b>{e(x['host'])}</b><br><span class='muted'>{e(x['os'])}</span></td><td>{e(x['role'])}</td><td>{e(x['site'])}</td>"
                     f"<td>{e(x['joined'] or '—')}</td><td>{e(x['trust'] or '—')}</td><td class='num'>{e(str(x['kvno']))} / {e(str(x['ad_kvno']))}</td>"
                     f"<td>{e(x['sssd'] or '—')}</td><td class='num'>{e(str(x['offset']))}{' s' if x['offset'] != '' else ''}</td><td>{_pill(x['status'])}</td>"
                     f"<td class='brk'>{e(x['findings'])}</td></tr>" for x in sorted(rv.hosts, key=lambda x: (order[x['status']], x['host']))]))
    h.append("<h2>Groups that grant sudo</h2>")
    h.append(_table(["Group", "Hosts", "Members", "Disabled or idle", "Status", "On"], [f"<tr><td><b>{e(x['group'])}</b></td><td class='num'>{x['hosts']}</td>"
                    f"<td class='num'>{e(str(x['members']))}</td><td class='num'>{x['stale']}</td><td>{_pill(x['status'])}</td><td class='brk muted'>{e(x['host_names'])}</td></tr>"
                    for x in rv.sudo], "No AD group grants sudo."))
    h.append("<h2>Linux computer objects with no host</h2>")
    h.append(_table(["Computer object", "OS", "Last logon", "Days", "OU", "Finding"], [f"<tr><td><b>{e(x['name'])}</b></td><td>{e(x['os'])}</td>"
                    f"<td class='num'>{e(x['last_logon'] or '—')}</td><td class='num'>{e(str(x['days'] if x['days'] is not None else '—'))}</td>"
                    f"<td class='brk muted'>{e(x['ou'])}</td><td>{_pill(x['finding'])}</td></tr>" for x in rv.orphans], "Every enabled Linux object has a host."))
    h.append("<footer class='muted'>A host is healthy when it reported, is joined, its test join passes, its keytab matches its computer object, SSSD is "
             "online, its clock is within the limit of the domain controllers and its name resolves. The limits, time sources and owners are this "
             "organisation's own policy (settings.json).</footer></main></body></html>")
    return "\n".join(h)
