# CVE-2022-32744: подделка kpasswd-запроса

Уязвимый Samba 4.15.5 может принять kpasswd-запрос с билетом, зашифрованным ключом, который знает сам пользователь. В лаборатории этим ключом является long-term key обычного `student`, полученный из его пароля.

Для настоящего повышения привилегий недостаточно отправить неизменённый билет: PoC также заменяет личность в зашифрованной части и PAC на Administrator, после чего заново подписывает PAC ключом `student`. Секреты `krbtgt` не используются.

## Автоматический запуск

```bash
python lab.py attack 1
```

Планируемая последовательность:

1. Получить начальный service ticket для `student`, у которого есть SPN `service/student`.
2. Расшифровать его своим long-term key, заменить клиента и PAC identity на Administrator RID 500, сохранив domain SID, времена и флаги.
3. Подписать PAC сервисным ключом `student` и заново зашифровать билет.
4. Отправить RFC 3244 запрос на TCP/464 для смены пароля Administrator на `NewAdmin!Lab2022`.
5. Получить новый Administrator TGT и CIFS service ticket.
6. Прочитать `adminshare/flag.txt` с обязательным Kerberos.

Успехом считается только фактическое чтение admin-only флага. Сам `KPASSWD_SUCCESS` или смена пароля самого `student` успехом не является.

## Ручной запуск

```bash
python lab.py shell
```

Внутри контейнера:

```bash
python /opt/lab/scenarios/01-kpasswd-takeover/exploit.py
klist -c /artifacts/admin-cifs.ccache
smbclient //dc1.lab.test/adminshare \
  --use-kerberos=required \
  --use-krb5-ccache=/artifacts/admin-cifs.ccache \
  -c 'get flag.txt -'
```

Ожидаемый флаг:

```text
FLAG{cve32744_domain_takeover}
```

После атаки исходный пароль Administrator уже не должен работать. Команда `python lab.py reset` пересоздаёт домен и восстанавливает исходные учётные данные.

После обновления Samba 4.15.13 подделанный запрос должен быть отклонён. `python lab.py verify-fixed` проверяет это отдельно от второго сценария.

> Полная цепочка является собственным PoC по материалам Samba и ещё требует runtime-подтверждения. Не следует считать её работающей только по успешному ответу kpasswd.

Источники: [описание Samba](https://www.samba.org/samba/security/CVE-2022-32744.html), [исправление](https://github.com/samba-team/samba/commit/bbad8f1de43d643e20f1a71c3466f08ed7c9d480).
