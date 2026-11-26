<#
.SYNOPSIS
    Exports the Active Directory side of the Linux AD integration review. Read-only.

.DESCRIPTION
    Writes three files to the output folder:
      - adcomputers.csv: every computer object whose operating system looks like Linux (as realm join and adcli write it),
        or that sits in the OUs you name, with its password age, last logon and key version number (msDS-KeyVersionNumber);
      - adgroups.csv: the members of the groups that grant logins or sudo on the Linux hosts (taken from hostcheck.csv
        when it is in the folder, plus the ones you name), nested groups expanded;
      - adusers.csv: those members with Enabled and LastLogonDate.
    Needs the ActiveDirectory module (RSAT) and read access to the domain. Changes nothing.

.EXAMPLE
    .\Export-LinuxAdObjects.ps1 -OutputFolder .\data -SearchBase 'OU=Linux,OU=Computers,DC=corp,DC=example' -Groups linux-admins, dba-sudo
#>
[CmdletBinding()]
param(
    [string] $OutputFolder = '.\data',
    [string[]] $SearchBase = @(),
    [string[]] $Groups = @(),
    [string] $Server
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
New-Item -ItemType Directory -Force -Path $OutputFolder | Out-Null
$common = @{}
if ($Server) { $common.Server = $Server }

function Save([object[]] $Rows, [string] $Name) {
    $Rows | Export-Csv -Path (Join-Path $OutputFolder $Name) -NoTypeInformation -Encoding UTF8
    Write-Host ("{0,-16} {1} rows" -f $Name, @($Rows).Count)
}

# --- Linux computer objects
$props = 'DNSHostName', 'Enabled', 'OperatingSystem', 'PasswordLastSet', 'LastLogonDate', 'msDS-KeyVersionNumber', 'DistinguishedName'
$linux = 'Linux|Ubuntu|Red Hat|RHEL|SUSE|Debian|Rocky|Alma|CentOS|Fedora'
$found = @{}
foreach ($c in Get-ADComputer -Filter 'OperatingSystem -like "*"' -Properties $props @common) {
    if ($c.OperatingSystem -match $linux) { $found[$c.DistinguishedName] = $c }
}
foreach ($ou in $SearchBase) {
    foreach ($c in Get-ADComputer -Filter * -SearchBase $ou -Properties $props @common) { $found[$c.DistinguishedName] = $c }
}
$computers = foreach ($c in $found.Values) {
    [pscustomobject]@{
        Name            = $c.Name
        DNSHostName     = $c.DNSHostName
        Enabled         = $c.Enabled
        OperatingSystem = $c.OperatingSystem
        PasswordLastSet = if ($c.PasswordLastSet) { $c.PasswordLastSet.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
        LastLogon       = if ($c.LastLogonDate) { $c.LastLogonDate.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
        Kvno            = $c.'msDS-KeyVersionNumber'
        OU              = ($c.DistinguishedName -replace '^CN=[^,]+,', '')
    }
}
Save ($computers | Sort-Object Name) 'adcomputers.csv'

# --- groups that grant logins or sudo: from hostcheck.csv and -Groups
$names = @($Groups)
$checks = Join-Path $OutputFolder 'hostcheck.csv'
if (Test-Path $checks) {
    foreach ($r in Import-Csv $checks) {
        $names += @(($r.SudoGroups + ';' + $r.PermittedGroups) -split ';' | ForEach-Object { ($_ -replace '^%', '' -replace '\\ ', ' ').Split('@')[0].Split('\')[-1].Trim() })
    }
}
$names = @($names | Where-Object { $_ -and $_ -notin 'domain users', 'authenticated users', 'everyone' } | Sort-Object -Unique)
$members = @{}
$rows = foreach ($g in $names) {
    $grp = Get-ADGroup -Filter "Name -eq '$($g -replace "'", "''")' -or SamAccountName -eq '$($g -replace "'", "''")'" @common
    if (-not $grp) { Write-Warning "Group not found in AD: $g"; continue }
    $m = @(Get-ADGroupMember -Identity $grp -Recursive @common | Where-Object objectClass -eq 'user')
    if (-not $m) { [pscustomobject]@{ Group = $g; Member = '' } }
    foreach ($u in $m) {
        $members[$u.SamAccountName] = $true
        [pscustomobject]@{ Group = $g; Member = $u.SamAccountName }
    }
}
Save $rows 'adgroups.csv'

# --- those members
$users = foreach ($sam in $members.Keys) {
    $u = Get-ADUser -Identity $sam -Properties Enabled, LastLogonDate @common
    [pscustomobject]@{
        User      = $u.SamAccountName
        Enabled   = $u.Enabled
        LastLogon = if ($u.LastLogonDate) { $u.LastLogonDate.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
    }
}
Save ($users | Sort-Object User) 'adusers.csv'
Write-Host "Done. With hosts.csv and hostcheck.csv in the same folder: python -m linuxad review $OutputFolder"
