# Data format

Five CSV files and a settings file in one folder. Comma or semicolon, UTF-8 or UTF-16. Column names are forgiving: the
names in brackets are also accepted. `hosts.csv` and `hostcheck.csv` are required; without the AD files the checks that
need them have nothing to look at. Host names are matched on the short name, case-insensitive (`app-01`,
`app-01.corp.example` and `APP-01$` are the same host); a computer object can also be matched on its DNS name, or on the
first 15 characters of a longer host name, which is the name the join gives the account.

## hosts.csv: the inventory

From Landscape (the computers list) or the CMDB: every Linux host that should be there.

| Column | Meaning |
|---|---|
| Host (Hostname) | Name |
| OS | Distribution and version |
| Role (Type) | `server`, `desktop` or `laptop`; roles outside `join_roles` are listed but not checked |
| Site (Location) | For the per-site table |
| Owner | Team |
| Landscape (Managed) | `yes` if registered |
| LastSeen | Last contact with Landscape |

## hostcheck.csv: what each host says

One row per host, written by `scripts/collect-linux-ad-health.sh` (read-only; run as root). When a host appears twice,
the newest row counts.

| Column | From | Meaning |
|---|---|---|
| Host, Collected | `hostname -s`, `date` | Who and when |
| Realm, Joined | `realm list` | The realm and whether the host is a `kerberos-member` |
| LoginPolicy, PermittedGroups | `realm list` | `allow-permitted-logins` with its groups, `allow-realm-logins`, `allow-any-login`… |
| TestJoin | `adcli testjoin` | `ok` or `fail` |
| Kvno | `klist -k /etc/krb5.keytab` | Key version of the machine account in the keytab |
| SSSD, Online | `systemctl is-active sssd`, `sssctl domain-status` | `active`/`failed`; `online`/`offline` |
| TimeSource, Offset | `chronyc tracking`; the DC's `currentTime` over LDAP when `ldapsearch` is there | Seconds the host is ahead (+) or behind (−) |
| DNSForward, DNSReverse | `host` | `ok`, `missing` or `mismatch` |
| SudoGroups | sudoers files | Groups given sudo, other than the local `sudo`, `wheel` and `admin` |
| LocalSudo | sudoers files | Named local accounts (UID 1000 or more) given sudo |

Sudo rules kept in AD and read through SSSD (`sudo_provider = ad`) are not in the sudoers files; add those groups to
`SudoGroups` by hand if you use them.

## adcomputers.csv, adgroups.csv, adusers.csv

Written by `scripts/Export-LinuxAdObjects.ps1` (read-only, ActiveDirectory module).

| File | Columns |
|---|---|
| adcomputers.csv | Name, DNSHostName, Enabled, OperatingSystem, PasswordLastSet, LastLogon (LastLogonDate, which can lag up to two weeks), Kvno (msDS-KeyVersionNumber), OU |
| adgroups.csv | Group, Member (one row per member, nested groups expanded) |
| adusers.csv | User, Enabled, LastLogon |

A computer object counts as Linux when its operating system says so (realm join and adcli fill it in) or when it matches
a host in the inventory.

## settings.json

| Setting | Default | Meaning |
|---|---|---|
| organisation | | Name in the title |
| review | now | When the review runs |
| join_roles | server, desktop, laptop | Roles that must be joined |
| report_days | 2 | A host check older than this does not count |
| seen_days | 7 | Not seen by Landscape for this long |
| stale_days | 90 | A computer or user account with no logon for this long |
| machine_pwd_days | 60 | A machine password older than this did not renew (SSSD renews it every 30 days by default) |
| kerberos_skew | 300 | Seconds; beyond this Kerberos refuses tickets |
| warn_offset | 60 | Seconds |
| ntp_sources | | The agreed time sources (names or their beginning); empty: not checked |
| sudo_max | 15 | Members of one group that grants sudo |
| score_amber, score_red | 95, 85 | Below these the result turns amber or red |
| previous_score | | Last review's score, for the trend |
| owners | | `linux`, `identity` and `network` |

## The checks

| Code | When | Severity |
|---|---|---|
| NOT-JOINED | A host in `join_roles` is not a kerberos-member | RED for servers, AMBER otherwise |
| NO-AD-OBJECT | Joined, but no computer object in AD | RED |
| NOT-REPORTING | No host check newer than `report_days` | AMBER |
| UNMANAGED | Not registered in Landscape, or not seen for `seen_days` | AMBER |
| AD-ORPHAN | An enabled Linux computer object with no host and no logon for `stale_days` | AMBER |
| AD-UNKNOWN | A Linux computer object with a recent logon that the inventory does not know | AMBER |
| TRUST-BROKEN | `adcli testjoin` fails | RED for servers, AMBER otherwise |
| KVNO-MISMATCH | The keytab and the computer object have different key versions | RED for servers, AMBER otherwise |
| SHARED-ACCOUNT | Two hosts map to one computer account (names longer than 15 characters, clones) | RED |
| MACHINE-PWD-OLD | The computer object's password is older than `machine_pwd_days` | AMBER |
| SSSD-DOWN | SSSD is not running | RED for servers, AMBER otherwise |
| SSSD-OFFLINE | SSSD runs but the domain is offline | AMBER |
| TIME-SKEW | Offset beyond `kerberos_skew`; beyond `warn_offset` | RED; AMBER |
| TIME-SOURCE | The time source is not in `ntp_sources` | AMBER |
| DNS-FORWARD, DNS-PTR | The A record is missing or points elsewhere; no matching PTR | AMBER |
| ACCESS-OPEN | Every domain account can sign in | RED for servers, AMBER otherwise |
| SUDO-BROAD | Sudo through Domain Users, or a group with more than `sudo_max` members | RED |
| SUDO-STALE | Members of a sudo group disabled or idle for `stale_days` | AMBER |
| SUDO-LOCAL | Named local accounts with sudo | AMBER |

## The score

A host's domain logins **work** when it reported, is joined, has a computer object to itself, its test join passes, its
keytab matches the object, SSSD is running and online, its clock is within `warn_offset` and its A record is right. The
score is the share of hosts in `join_roles` where they work. Hosts that work but have findings (open logins, sudo, PTR,
Landscape) are marked *attention*.
