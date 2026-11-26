"""Linux AD Integration Health: every Linux server and desktop joined to Active Directory checked from both sides: the
host (realm, trust, keytab, SSSD, time, DNS, login policy and sudo) and the domain (computer objects, machine passwords and
the groups that grant sudo): broken trusts, cloned hosts sharing an account, clock skew, hosts open to every domain user,
root through oversized groups and computer objects nobody owns."""
__version__ = "1.0.0"
