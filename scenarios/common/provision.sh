#!/bin/sh
set -eu

SMB_CONF=/etc/samba/smb.conf
MARKER=/var/lib/samba/private/.kerberos-cve-lab-provisioned

if [ -f "$MARKER" ]; then
    echo "[*] Lab users and shares are already provisioned."
    exit 0
fi

echo "[*] Creating synthetic domain users..."
if ! samba-tool user list | grep -qx 'expired'; then
    samba-tool user add expired 'Student!Lab2022' \
        --use-username-as-cn \
        --must-change-at-next-login
fi

if ! samba-tool user list | grep -qx 'student'; then
    samba-tool user create student 'Student!Lab2022'
fi

if ! samba-tool user list | grep -qx 'svcflag'; then
    samba-tool user create svcflag 'Summer2022!'
fi

if ! samba-tool spn list svcflag | grep -Fq 'HTTP/flag.lab.test'; then
    samba-tool spn add HTTP/flag.lab.test svcflag
fi

# AES128 (0x08) + AES256 (0x10), without the RC4 (0x04) bit.
# `net ads enctypes` performs KDC discovery, while the separately installed
# Alpine ldb-tools lacks an ldapi backend in this old image. Modify this one
# non-secret attribute directly in Samba's local database as container root.
# The DC is restarted by lab.py immediately after provisioning.
LDB_URL=/var/lib/samba/private/sam.ldb
SVC_DN='CN=svcflag,CN=Users,DC=lab,DC=test'
if ! command -v ldbmodify >/dev/null 2>&1; then
    apk add --no-cache ldb-tools
fi
SAMBA_DSDB=$(find /usr/lib -name samba_dsdb.so -print | head -n 1)
if [ -z "$SAMBA_DSDB" ]; then
    echo '[ERROR] Cannot locate Samba LDB modules (samba_dsdb.so).' >&2
    exit 1
fi
LDB_MODULES_PATH="${SAMBA_DSDB%/*}:/usr/lib/ldb/modules/ldb"
export LDB_MODULES_PATH
LDIF=$(mktemp)
trap 'rm -f "$LDIF"' EXIT
cat > "$LDIF" <<'EOF'
dn: CN=svcflag,CN=Users,DC=lab,DC=test
changetype: modify
replace: msDS-SupportedEncryptionTypes
msDS-SupportedEncryptionTypes: 24
-
EOF
ldbmodify -H "$LDB_URL" "$LDIF"
echo "[*] svcflag encryption types:"
ldbsearch -H "$LDB_URL" -b "$SVC_DN" msDS-SupportedEncryptionTypes

mkdir -p /srv/expiredshare /srv/protected
printf '%s\n' 'flag{kpasswd_canonicalization_bypass}' > /srv/expiredshare/flag.txt
printf '%s\n' 'FLAG{cve45141_second_flag}' > /srv/protected/flag.txt
chmod 0755 /srv/expiredshare /srv/protected
chmod 0444 /srv/expiredshare/flag.txt /srv/protected/flag.txt

if ! grep -q '^    ntlm auth = disabled$' "$SMB_CONF"; then
    sed -i '/^\[global\]$/a\    ntlm auth = disabled' "$SMB_CONF"
fi

if ! grep -q '^    map to guest = Never$' "$SMB_CONF"; then
    sed -i '/^\[global\]$/a\    map to guest = Never' "$SMB_CONF"
fi

if ! grep -q '^\[expiredshare\]$' "$SMB_CONF"; then
    cat >> "$SMB_CONF" <<'EOF'

[expiredshare]
    path = /srv/expiredshare
    read only = yes
    valid users = LAB\expired
    guest ok = no
EOF
fi

if ! grep -q '^\[protected\]$' "$SMB_CONF"; then
    cat >> "$SMB_CONF" <<'EOF'

[protected]
    path = /srv/protected
    read only = yes
    valid users = LAB\svcflag
    guest ok = no
EOF
fi

testparm -s >/dev/null

touch "$MARKER"

echo "[*] Samba version: $(samba --version)"
echo "[*] expired password attributes (pwdLastSet must be 0):"
samba-tool user show expired --attributes=pwdLastSet,accountExpires,userAccountControl
