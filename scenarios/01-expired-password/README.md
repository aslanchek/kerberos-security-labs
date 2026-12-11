# CVE-2022-2031: ограничение истёкшего пароля

У `expired` установлен `pwdLastSet=0`: перед обычной работой требуется смена пароля. При этом учётная запись уже имеет доступ к `expiredshare`.

Уязвимый Samba/Heimdal смешивает назначение билета `kadmin/changepw` и TGT. Запрос с `canonicalize` может вернуть `krbtgt`, который затем принимается для получения service ticket.

## Автоматический запуск

```bash
python lab.py attack 1
```

Скрипт `exploit.py` последовательно:

1. Проверяет, что обычный AS-REQ завершается `KDC_ERR_KEY_EXPIRED`.
2. Запрашивает начальный билет `kadmin/changepw` с `canonicalize`.
3. Проверяет, что возвращённый билет имеет service `krbtgt` (возможна также запись `krbtgt/LAB.TEST`).
4. Нормализует незашифрованное внешнее `Ticket.sname` из `krbtgt` в `krbtgt/LAB.TEST`, как в регрессионных тестах Samba.
5. Получает `cifs/dc1.lab.test` и сохраняет его в `/artifacts/expired-cifs.ccache`.
6. Через `lab.py` вызывается `smbclient` с обязательным Kerberos и читается флаг.

Это не RCE и не получение Domain Admin. Доступ ограничен правами `expired`; нарушение состоит в обходе ограничения истёкшего пароля.

## Ручной запуск

```bash
python lab.py shell
```

Внутри контейнера:

```bash
python /opt/lab/scenarios/01-expired-password/exploit.py
klist -c /artifacts/expired-cifs.ccache
smbclient //dc1.lab.test/expiredshare \
  --use-kerberos=required \
  --use-krb5-ccache=/artifacts/expired-cifs.ccache \
  -c 'get flag.txt -'
```

Ожидаемый флаг:

```text
flag{kpasswd_canonicalization_bypass}
```

На исправленном KDC `exploit.py` завершается кодом `10` и меткой `[PATCHED]`. Полная проверка обеих атак после обновления: `python lab.py verify-fixed` на хосте.

Источники: [описание Samba](https://www.samba.org/samba/security/CVE-2022-2031.html), [исправляющий коммит](https://github.com/samba-team/samba/commit/c0282bbbc132f0409d97f5745ad34eec99176f5d).
