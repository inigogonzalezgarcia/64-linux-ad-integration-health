#!/bin/bash
# Read-only check of one Linux host joined to Active Directory. Prints one CSV row for hostcheck.csv
# (add --header for the header line). Run it as root, from a Landscape script, Ansible or a loop over SSH:
#   sudo ./collect-linux-ad-health.sh --header > hostcheck.csv
#   for h in $(cat hosts.txt); do ssh "$h" 'sudo bash -s' < collect-linux-ad-health.sh >> hostcheck.csv; done
# It changes nothing. It uses realm, adcli, klist, systemctl, sssctl, chronyc, getent/host and the sudoers files;
# a tool that is missing leaves its column empty. Needs: realmd, adcli, krb5-user/krb5-workstation, sssd-tools, chrony.
set -u
export LC_ALL=C
HEADER="Host,Collected,Realm,Joined,LoginPolicy,PermittedGroups,TestJoin,Kvno,SSSD,Online,TimeSource,Offset,DNSForward,DNSReverse,SudoGroups,LocalSudo"
[ "${1:-}" = "--header" ] && { echo "$HEADER"; shift; }

csv() { local v="${1//\"/\"\"}"; printf '"%s"' "$v"; }
have() { command -v "$1" >/dev/null 2>&1; }

host=$(hostname -s)
fqdn=$(hostname -f 2>/dev/null || hostname)
collected=$(date '+%Y-%m-%d %H:%M:%S')

realm="" joined="no" policy="" permitted=""
if have realm; then
    r=$(realm list 2>/dev/null)
    realm=$(printf '%s\n' "$r" | awk '/^[^ ]/ {print toupper($1); exit}')
    printf '%s\n' "$r" | grep -q 'configured: kerberos-member' && joined="yes"
    policy=$(printf '%s\n' "$r" | awk -F': ' '/login-policy:/ {print $2; exit}')
    permitted=$(printf '%s\n' "$r" | awk -F': ' '/permitted-groups:/ {print $2; exit}' | sed 's/, */;/g')
fi

testjoin=""
if [ "$joined" = "yes" ] && have adcli; then
    if adcli testjoin >/dev/null 2>&1; then testjoin="ok"; else testjoin="fail"; fi
fi

kvno=""
if [ -r /etc/krb5.keytab ] && have klist; then
    short_up=$(echo "$host" | tr '[:lower:]' '[:upper:]' | cut -c1-15)
    kvno=$(klist -k /etc/krb5.keytab 2>/dev/null | P="${short_up}\$@" awk 'index($2, ENVIRON["P"]) == 1 {k=$1} END {print k}')
fi

sssd="" online=""
if have systemctl; then sssd=$(systemctl is-active sssd 2>/dev/null); fi
if [ -n "$realm" ] && have sssctl; then
    online=$(sssctl domain-status "$(echo "$realm" | tr '[:upper:]' '[:lower:]')" 2>/dev/null | awk -F': ' '/Online status/ {print tolower($2); exit}')
fi

source="" offset=""
if have chronyc; then
    t=$(chronyc -n tracking 2>/dev/null)
    source=$(chronyc tracking 2>/dev/null | awk -F'[()]' '/Reference ID/ {print $2; exit}')
    # "System time : 0.000012345 seconds fast of NTP time": fast means ahead of the source
    offset=$(printf '%s\n' "$t" | awk '/System time/ {v=$4; if ($6 == "slow") v=-v; printf "%.3f", v}')
fi
# Offset to the domain controllers themselves, when the source is not one of them: the DC's currentTime over LDAP
if [ -n "$realm" ] && have ldapsearch && have host; then
    dc=$(host -t SRV "_ldap._tcp.$(echo "$realm" | tr '[:upper:]' '[:lower:]')" 2>/dev/null | awk '/has SRV/ {sub(/\.$/, "", $NF); print $NF; exit}')
    if [ -n "$dc" ]; then
        ct=$(ldapsearch -LLL -x -H "ldap://$dc" -s base -b "" currentTime 2>/dev/null | awk '/^currentTime:/ {print $2}')
        if [ -n "$ct" ]; then
            dcs=$(date -u -d "$(echo "$ct" | sed -E 's/^(....)(..)(..)(..)(..)(..).*/\1-\2-\3 \4:\5:\6/')" +%s 2>/dev/null)
            [ -n "$dcs" ] && offset=$(( $(date -u +%s) - dcs ))
        fi
    fi
fi

forward="" reverse=""
if have host; then
    a=$(host -t A "$fqdn" 2>/dev/null | awk '/has address/ {print $NF; exit}')
    myips=$(hostname -I 2>/dev/null)
    if [ -z "$a" ]; then forward="missing"; elif [[ " $myips " == *" $a "* ]]; then forward="ok"; else forward="mismatch"; fi
    if [ -n "$a" ]; then
        ptr=$(host "$a" 2>/dev/null | awk '/pointer/ {sub(/\.$/, "", $NF); print tolower($NF); exit}')
        if [ -z "$ptr" ]; then reverse="missing"; elif [ "$ptr" = "$(echo "$fqdn" | tr '[:upper:]' '[:lower:]')" ]; then reverse="ok"; else reverse="mismatch"; fi
    fi
fi

# sudo: groups (other than the local sudo, wheel and admin) and named local users given sudo in the sudoers files.
# Rules kept in AD and read through SSSD (sudo_provider = ad) are not listed here.
sudo_groups="" local_sudo=""
files=$(ls /etc/sudoers /etc/sudoers.d/* 2>/dev/null)
if [ -n "$files" ]; then
    lines=$(grep -hEv '^\s*(#|Defaults|$|@include|Cmnd_Alias|Host_Alias|Runas_Alias|User_Alias)' $files 2>/dev/null)
    # a space inside a name is written "\ " in sudoers (%domain\ users@...): keep it as one field
    sudo_groups=$(printf '%s\n' "$lines" | sed 's/\\ /\x01/g' | awk '$1 ~ /^%/ {g=$1; sub(/^%/, "", g); gsub(/\001/, " ", g); print g}' \
        | grep -vxE 'sudo|wheel|admin' | sort -u | paste -sd';' -)
    local_sudo=$(printf '%s\n' "$lines" | awk '$1 !~ /^%/ && $1 != "root" && $1 != "" {print $1}' | while read -r u; do
        getent passwd "$u" 2>/dev/null | awk -F: '$3 >= 1000 && $1 !~ /@/ {print $1}'; done | sort -u | paste -sd';' -)
fi

printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "$(csv "$host")" "$(csv "$collected")" "$(csv "$realm")" "$joined" "$(csv "$policy")" \
    "$(csv "$permitted")" "$testjoin" "$kvno" "$sssd" "$online" "$(csv "$source")" "$offset" "$forward" "$reverse" "$(csv "$sudo_groups")" "$(csv "$local_sudo")"
