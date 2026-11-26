# Running the Linux AD integration review

## Every month

1. Export the inventory from Landscape (or the CMDB) as `hosts.csv`.
2. Run `scripts/collect-linux-ad-health.sh` on every host as root, from a Landscape script, Ansible or a loop over SSH, and collect the rows in `hostcheck.csv` (the first run with `--header`).
3. Run `scripts/Export-LinuxAdObjects.ps1 -OutputFolder .\data` with `hostcheck.csv` already in the folder, so it knows which groups to read.
4. Run `python -m linuxad review data --out output` and open `output/report.html`.
5. Fix the red ones first: a clock past the Kerberos limit or a broken trust means domain users cannot sign in.
6. Take `linux-ad-pack.md` to the infrastructure review; each decision gets an owner and a date.

## Repairing a broken trust

1. On the host: `adcli testjoin` and `klist -k /etc/krb5.keytab`; in AD, the object's `msDS-KeyVersionNumber`.
2. If the versions differ, find what reset the account first (a clone, a rejoin from another host with the same 15-character name, a reset in the console), or it will break again.
3. `realm leave`, then `realm join` with the right OU (and `--computer-name` when the host name is longer than 15 characters); check a domain login and `sudo -l` with a test account.

## Cloned virtual machines

Change the host name and remove the keytab before the first boot on the network, then join. A template must never be
joined to the domain itself.

## Who can sign in and who is root

- Logins: `allow-permitted-logins` with a group per team; never the whole realm on a server.
- Sudo: a group per team or service with an owner, reviewed every quarter; no `Domain Users`, no named local accounts.

## Computer objects with no host

Disable them, write the date in the description, and delete them after the wait the organisation agreed.

## What to keep as evidence

The pack, the CSVs and the exports of the month, stored where the infrastructure team keeps its reviews.
