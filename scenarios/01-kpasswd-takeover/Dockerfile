FROM python:3.11-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_INDEX_URL=https://pypi.org/simple

RUN set -eux; \
    if [ -f /etc/apt/sources.list.d/debian.sources ]; then \
        sed -i \
          -e 's|https://deb.debian.org/debian-security|https://mirror.yandex.ru/debian-security|g' \
          -e 's|https://deb.debian.org/debian|https://mirror.yandex.ru/debian|g' \
          -e 's|http://deb.debian.org/debian-security|https://mirror.yandex.ru/debian-security|g' \
          -e 's|http://deb.debian.org/debian|https://mirror.yandex.ru/debian|g' \
          /etc/apt/sources.list.d/debian.sources; \
    elif [ -f /etc/apt/sources.list ]; then \
        sed -i \
          -e 's|https://deb.debian.org/debian-security|https://mirror.yandex.ru/debian-security|g' \
          -e 's|https://deb.debian.org/debian|https://mirror.yandex.ru/debian|g' \
          -e 's|http://deb.debian.org/debian-security|https://mirror.yandex.ru/debian-security|g' \
          -e 's|http://deb.debian.org/debian|https://mirror.yandex.ru/debian|g' \
          /etc/apt/sources.list; \
    fi; \
    printf '%s\n' 'Acquire::Retries "3";' 'Acquire::https::Timeout "20";' \
      > /etc/apt/apt.conf.d/99lab-timeouts

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      krb5-user \
      samba-client \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir \
      "https://codeload.github.com/fortra/impacket/tar.gz/04de177a4bbb8f7693c0056eb5a94aa94f48a40f"

RUN python -c "import inspect; from impacket.krb5.kerberosv5 import getKerberosTGS; assert 'checksumtype' in inspect.signature(getKerberosTGS).parameters"

WORKDIR /opt/lab
CMD ["/bin/bash"]
