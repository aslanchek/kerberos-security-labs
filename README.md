# Лабораторный стенд Kerberos

Два сценария на одном Samba AD DC:

1. **CVE-2022-32744** — подделка kpasswd-запроса и сброс пароля Administrator с последующим чтением admin-only флага.
2. **CVE-2022-45141** — ошибочная выдача RC4-HMAC service ticket при AES-only настройке.

Обе уязвимости относятся к реализации **Samba/Heimdal**, а не ко всему стандарту Kerberos. Во втором сценарии дополнительно используется намеренно слабый пароль сервисной учётной записи.

## Запуск

Нужны Docker с Compose v2 и Python 3.9+ на хосте. Все остальные зависимости находятся в контейнерах.

```bash
python lab.py up
python lab.py attack 1
python lab.py attack 2
```

Успешная атака читает флаг через SMB. Простой показ файла из исходников атакой не считается.

## Исправление

```bash
python lab.py fix
python lab.py verify-fixed
```

`fix` показывает текущую версию и выполняет внутри DC:

```bash
apk update && apk add --upgrade samba-dc
```

Затем контроллер перезапускается; требуется Samba **4.15.13**. Ручной эквивалент:

```bash
docker compose exec dc sh -c 'apk update && apk add --upgrade samba-dc'
docker compose restart dc
docker compose exec dc samba --version
```

После обновления:

- первая атака (сброс пароля Administrator) должна блокироваться;
- второй KDC должен выдавать AES вместо RC4;
- слабый пароль `Summer2022!` всё равно подбирается по учебному словарю — обновление не исправляет слабые пароли.

## Управление

```bash
python lab.py shell       # оболочка атакующего сценария 1
python lab.py shell 2     # оболочка атакующего сценария 2
python lab.py reset       # пересоздать уязвимый стенд
python lab.py down        # удалить контейнеры и сеть этого проекта
```

Билеты, хеши и pot-файлы John сохраняются в `.artifacts/`.

## Учебные учётные записи

| Имя | Назначение |
|---|---|
| `student` | обычный пользователь с SPN `service/student`, без доступа к защищённым шарам |
| `svcflag` | SPN `HTTP/flag.lab.test`, AES-only, слабый пароль, доступ к `protected` |

## Подробности

- [Сценарий 1: CVE-2022-32744](scenarios/01-kpasswd-takeover/README.md)
- [Сценарий 2: CVE-2022-45141](scenarios/02-rc4-downgrade/README.md)
- [Бриф для доклада и презентации](PRESENTATION_BRIEF.md)

Стенд не использует статические IP и подсети, проброс портов, host network, внешние тома или изменения `/etc/hosts`. Compose создаёт отдельную сеть проекта с динамической адресацией. Образ Samba 4.15.5 и John закреплены по digest; Impacket закреплён по коммиту `04de177a` с необходимым TGS-checksum, а атакующие среды разделены по контейнерам.

> На хосте уже подтверждены запуск стенда и вторая атака с получением флага. Первый сценарий использует собственный PoC CVE-2022-32744 и должен быть отдельно проверен перед демонстрацией; успешный kpasswd-ответ без чтения admin-only флага успехом не считается.

Источники: [CVE-2022-32744](https://www.samba.org/samba/security/CVE-2022-32744.html), [CVE-2022-45141](https://www.samba.org/samba/security/CVE-2022-45141.html).
