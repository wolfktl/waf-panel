# waf-panel

Веб-панель для просмотра и правки списков **CrowdSec** и **WAF** (auto-block).
Читает файлы напрямую (ничего не подключается к роутеру). Один `app.py` на Flask.

Вкладки:
- **Обзор** — счётчики по всем спискам;
- **CS Whitelist** — вайт-лист CrowdSec (чтение + добавление/удаление);
- **CS Blocklist** — блок-лист CrowdSec `blocklist.rsc` (только чтение, поиск);
- **WAF Whitelist** — вайт-лист WAF (чтение + добавление/удаление);
- **WAF Blocklist** — блок-лист WAF `blocked.rsc` (только чтение, поиск);
- **История** — изменения вайт-листов через панель.

Блок-листы (`*.rsc`) парсятся по `address=...` (IPv4/IPv6 + CIDR). Вайт-листы —
плоские файлы (одна запись на строку), запись **атомарная** (temp → rename, chmod
644), с валидацией IP/подсети.

## Запуск

```bash
cp .env.example .env     # при необходимости поправить пути
docker compose up -d --build
# панель на http://<host>:8088
```

## Монтирование (важно!)

Монтируйте **каталоги**, а не отдельные файлы. При bind-mount одного файла атомарная
перезапись генераторами (`install`/`mv` → новый инод) ломает монтирование, и панель
видит пустоту (инод-пиннинг). В `docker-compose.yml`:

```yaml
    volumes:
      - /mnt/storage/data:/data                            # crowdsec/blocklist.rsc, waf/blocked.rsc
      - /mnt/storage/crowdsec:/data/csroot                 # whitelist.txt (CrowdSec)
      - /mnt/storage/auto-block-waf/state:/data/wafstate   # whitelist.txt (WAF)
```

Пути к файлам внутри контейнера — в `.env`:
```ini
CS_BLOCKLIST=/data/crowdsec/blocklist.rsc
CS_WHITELIST=/data/csroot/whitelist.txt
WAF_BLOCKLIST=/data/waf/blocked.rsc
WAF_WHITELIST=/data/wafstate/whitelist.txt
HISTORY_LOG=/data/panel-history.log
```

Панель пишет только вайт-листы (`CS_WHITELIST`, `WAF_WHITELIST`) и `HISTORY_LOG` —
их каталоги должны быть доступны контейнеру на запись. `crowdsec-update.sh` и
`auto-block-suspicious.sh` читают те же вайт-листы со своей стороны — связь по файлам,
без изменений в самих генераторах.

## Авторизация

Логин включается, как только задан пароль в `.env`:
```ini
PANEL_USER=admin
PANEL_PASSWORD=ваш_пароль
```
Безопаснее — хранить хэш (тогда `PANEL_PASSWORD` не нужен):
```bash
python3 -c "from werkzeug.security import generate_password_hash as g; print(g('ваш_пароль'))"
# полученное -> PANEL_PASSWORD_HASH=... в .env
```
Если пароль не задан — панель работает без авторизации (как раньше). Сессия живёт
7 дней, подписывается ключом из `SECRET_KEY` (по умолчанию выводится из пароля, так
что стабилен между воркерами; смена пароля разлогинивает всех). `/healthz` доступен
без логина — для healthcheck.

## Безопасность

Панель слушает HTTP без TLS. Закройте порт файрволом или поставьте перед ней
nginx+TLS и аутентификацию. По умолчанию контейнер работает от root (может писать в
примонтированные каталоги); для non-root задайте `user:` и права на каталоги.
