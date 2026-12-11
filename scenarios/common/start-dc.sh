#!/bin/sh
set -eu

# The image contains a second, MIT Kerberos KDC. This lab exercises the
# Heimdal KDC embedded in Samba, so remove the extra service before startup.
sed -i '/^\[program:kerberos\]$/,+1d' /etc/supervisor/conf.d/supervisord.conf

# Use the nearer Alpine mirror only inside this disposable DC container.
sed -i 's|https://dl-cdn.alpinelinux.org/alpine|https://mirror.yandex.ru/mirrors/alpine|g' \
    /etc/apk/repositories

exec /entrypoint.sh app:start
