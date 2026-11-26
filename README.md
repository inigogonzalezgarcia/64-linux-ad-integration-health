# Linux AD Integration Health

The question for the Linux and identity teams once a month: can domain users still sign in to every Linux host, and who can become root? It reads every Linux server, desktop and laptop joined to Active Directory from both sides, the host and the domain, and puts together:

- **Inventory and AD objects:** hosts that should be joined and are not, hosts that stopped reporting or that Landscape has lost, Linux computer objects nobody owns, and joined hosts the inventory does not know.
- **Domain trust:** a failed `adcli testjoin`, a keytab whose key version no longer matches the computer object, two hosts sharing one computer account, machine passwords that stopped renewing.
- **SSSD, time and DNS:** SSSD stopped or offline, clocks drifting towards the Kerberos limit, time sources outside the agreed list, missing A and PTR records.
- **Logins and sudo:** hosts where every domain account can sign in, root through Domain Users or an oversized group, sudo groups with disabled or idle members, and named local sudoers.

Every finding has an owner and a due date, the share of hosts where domain logins work is the **score**, with a table per site, the choices (repair trusts, fix time, close logins and root, clean up sudo, make the inventory and AD agree, fix DNS) become **decisions**, and `linux-ad-pack.md` is the page for the infrastructure review.

Python 3.10+, standard library only. It runs with fictional demo data out of the box. A read-only Bash collector runs on each host, and a read-only PowerShell script exports the AD side.

It sits next to [19-ad-infra-health-check](https://github.com/inigogonzalezgarcia/19-ad-infra-health-check), which checks Active Directory itself, and [37-iam-access-review](https://github.com/inigogonzalezgarcia/37-iam-access-review), for who has access to what.

![Report generated from the demo data](docs/report.webp)

## Why

Linux joined to AD works quietly until one morning it does not:

- two servers named `analytics-worker-01` and `analytics-worker-02` were joined with the same 15-character account name, so every time one renews its password the other loses the trust;
- someone pressed *Reset Account* on a computer object in the console, and the keytab on the server no longer matches;
- an SFTP server in the DMZ takes its time from a public pool and drifts seven minutes from the domain controllers, past what Kerberos accepts;
- the build servers were joined with the default login policy, and a sudoers line gives root to Domain Users;
- a group that grants sudo on 29 servers still holds two leavers.

The review reads the hosts and the domain together and turns them into a short list of decisions. The limits, the agreed time sources and the owners are in `settings.json`; the rules are in `linuxad/checks.py`.

## What it checks

| Area | Code | Finding | Severity |
|---|---|---|---|
| Inventory and AD objects | NOT-JOINED, NO-AD-OBJECT | Should be joined and is not; joined with no computer object | RED for servers / RED |
| Inventory and AD objects | NOT-REPORTING, UNMANAGED, AD-ORPHAN, AD-UNKNOWN | No recent check; lost by Landscape; objects with no host; hosts the inventory does not know | AMBER |
| Domain trust | TRUST-BROKEN, KVNO-MISMATCH, SHARED-ACCOUNT | Test join fails; keytab and object disagree; two hosts on one account | RED |
| Domain trust | MACHINE-PWD-OLD | The machine password stopped renewing | AMBER |
| SSSD, time and DNS | SSSD-DOWN, TIME-SKEW | SSSD stopped; clock past the Kerberos limit | RED (AMBER for a smaller drift) |
| SSSD, time and DNS | SSSD-OFFLINE, TIME-SOURCE, DNS-FORWARD, DNS-PTR | Domain offline; time source outside the list; A or PTR records | AMBER |
| Logins and sudo | ACCESS-OPEN, SUDO-BROAD | Every domain account can sign in; root through Domain Users or a group that is too big | RED |
| Logins and sudo | SUDO-STALE, SUDO-LOCAL | Disabled or idle members of sudo groups; named local sudoers | AMBER |

The limits are this tool's example of an organisation's own policy, not a vendor's or a standard's. [docs/data-format.md](docs/data-format.md) has every rule, column, setting and how the score is calculated.

## Outputs

| File | What |
|---|---|
| `report.html` | Score with its trend, tiles, decisions, every finding by area, sites, every host, the groups that grant sudo and computer objects with no host |
| `linux-ad-pack.md` | One page for the infrastructure review: result, decisions, red findings, headlines, sites and sudo groups |
| `hosts-review.csv` | Every host with its realm, trust, key versions, SSSD, time, login policy, sudo groups, status and findings |
| `sudo-groups.csv`, `ad-orphans.csv` | Each group that grants sudo with its members and the stale ones; Linux computer objects with no host |
| `findings.csv`, `actions.csv` | Every finding with severity, owner and due date; the same as actions with a reference and a done column |

## Try it

```bash
git clone https://github.com/inigogonzalezgarcia/64-linux-ad-integration-health.git
cd 64-linux-ad-integration-health
python -m linuxad demo
```

Open `output/report.html` and `output/linux-ad-pack.md`.

### The demo data

The demo is a made-up engineering company, Litware Engineering, reviewing its Linux estate on Thursday 26 November 2026: 30 servers on Red Hat Enterprise Linux and Ubuntu in the data centre and the DMZ, 47 Ubuntu workstations and 12 laptops in Madrid and Bilbao, 99 computer objects in AD and the groups that grant logins and sudo.

Everything is fictional: names, addresses and figures. The problems are placed on purpose:

- **Trust:** the two analytics workers share one computer account; a reporting database server's account was reset from AD (keytab version 3, AD 5); the Git server's computer object was deleted; three laptops have not renewed their machine password in 77 to 131 days.
- **Time and DNS:** the SFTP server in the DMZ is 413 seconds ahead of the domain controllers, taking its time from a public pool; two more DMZ servers use sources outside the list; five Bilbao workstations cannot reach the domain; nine data centre servers have no PTR record.
- **Logins and sudo:** two build servers and the jump host let every domain account sign in, and the build servers give root to Domain Users; four members of `linux-admins` are disabled or idle; six servers have named local sudoers.
- **Inventory:** a backup proxy and a lab workstation are not joined; four hosts stopped reporting; eleven computer objects have no host and two hosts sign in to the domain without being in the inventory.

The result: **RED**; domain logins work on 70 of 89 hosts (78.7 %), 13.1 points down on the last review; 19 hosts broken and 20 more that work but need attention; 11 red and 13 amber findings and 6 decisions.

## Use it with your own data

1. Export the inventory from Landscape or the CMDB as `data/hosts.csv` ([docs/data-format.md](docs/data-format.md)).
2. Run the collector on every host as root (read-only), from a Landscape script, Ansible or SSH:
   ```bash
   sudo ./scripts/collect-linux-ad-health.sh --header > data/hostcheck.csv      # first host
   for h in $(cat hosts.txt); do ssh "$h" 'sudo bash -s' < scripts/collect-linux-ad-health.sh >> data/hostcheck.csv; done
   ```
   It uses `realm`, `adcli`, `klist`, `systemctl`, `sssctl`, `chronyc`, `host` and the sudoers files, and leaves a column empty when a tool is missing.
3. Export the AD side (read-only, ActiveDirectory module):
   ```powershell
   .\scripts\Export-LinuxAdObjects.ps1 -OutputFolder .\data
   ```
4. Adjust `data/settings.json`: the limits, the agreed time sources and the owners, then build the outputs:
   ```bash
   python -m linuxad review data/
   ```

[docs/review-runbook.md](docs/review-runbook.md) has the monthly cycle, how to repair a broken trust, what to do with cloned virtual machines, who should be able to sign in and be root, and what to keep as evidence.

The exports contain host names, user names and group members. Keep them inside your organisation:

- real files at the top level (`hosts*.csv`, `hostcheck*.csv`, `adcomputers*.csv`, `adgroups*.csv`, `adusers*.csv`, `settings.json`, `data/`) and the `output/` folder are excluded from Git by `.gitignore`;
- only the fictional files in `sample_data/` are committed.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

GitHub Actions runs them on Python 3.10 and 3.12 on every push, checks that the committed sample data is what the simulator writes, and keeps the demo report and a screenshot as build artifacts.

15 tests: host, account and group names; an estate with no findings; hosts not joined and joined with no AD object; reporting, Landscape, orphan and unknown objects; a broken trust with key versions; long names sharing one account; old machine passwords; SSSD, time and DNS; open logins and broad sudo; stale sudo members and local sudoers; the host status and the score; other column names and missing files; the newest check winning; the demo end to end; and a deterministic demo.

## Next steps

- Run it every month and keep the score as `previous_score`.
- Read sudo rules kept in AD through SSSD, next to the sudoers files.
- Add the OS versions and their support dates from the organisation's own list.
- Run the collector from Landscape on a schedule and send the red findings to the Linux team's channel the same day.

## Background

Built from my work with Linux joined to Active Directory:

- Ubuntu desktops managed with Ubuntu Landscape, and Red Hat servers;
- Active Directory, DNS and DHCP on Windows Server, GPO and Microsoft Entra ID;
- Bash and PowerShell for day-to-day operations.

Written from scratch with fictional data; no employer data, systems or exports are used.

## Customisation and contact

Want this adapted to your environment? For example:

- your own login and sudo policy and naming conventions;
- the collector run from Landscape, Ansible or your own tooling;
- the inventory from your CMDB instead of Landscape;
- the pack in your team's wiki or ticketing tool.

Get in touch:

- Website (contact form): [inigogonzalezgarcia.github.io](https://inigogonzalezgarcia.github.io/about.html#contacto)
- LinkedIn: [linkedin.com/in/igonzalez93](https://www.linkedin.com/in/igonzalez93)

## License

MIT
