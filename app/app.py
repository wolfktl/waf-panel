#!/usr/bin/env python3
"""
WAF / CrowdSec panel — читает файлы блок-/вайт-листов CrowdSec и WAF.
Один файл, Flask. Пути к файлам задаются через переменные окружения (.env).
Блок-листы — только чтение; вайт-листы — чтение + добавление/удаление (атомарная
запись, chmod 644). Ничего не подключается к роутеру — только файлы.
"""
import os
import re
import hmac
import hashlib
import ipaddress
import tempfile
from datetime import datetime, timedelta
from flask import Flask, request, redirect, url_for, render_template_string, abort, session, jsonify
from werkzeug.security import check_password_hash

import db
import mikrotik

app = Flask(__name__)
db.init()

# ----------------------------- Авторизация ----------------------------------
# Логин включается, когда задан PANEL_PASSWORD или PANEL_PASSWORD_HASH.
# Пароль можно хранить хэшем (werkzeug): сгенерировать —
#   python3 -c "from werkzeug.security import generate_password_hash as g; print(g('пароль'))"
PANEL_USER = os.environ.get("PANEL_USER", "admin")
PANEL_PASSWORD = os.environ.get("PANEL_PASSWORD", "")
PANEL_PASSWORD_HASH = os.environ.get("PANEL_PASSWORD_HASH", "")
AUTH_ENABLED = bool(PANEL_PASSWORD or PANEL_PASSWORD_HASH)

# SECRET_KEY для подписи сессии. Должен быть стабилен между воркерами gunicorn,
# поэтому при отсутствии выводим его детерминированно из пароля (смена пароля
# разлогинит всех — это ок).
_sk = os.environ.get("SECRET_KEY", "")
if not _sk:
    _base = PANEL_PASSWORD_HASH or PANEL_PASSWORD or "insecure-dev-key"
    _sk = hashlib.sha256(("waf-panel:" + _base).encode()).hexdigest()
app.secret_key = _sk
app.permanent_session_lifetime = timedelta(days=7)


def _check_pw(p):
    if PANEL_PASSWORD_HASH:
        try:
            return check_password_hash(PANEL_PASSWORD_HASH, p)
        except Exception:
            return False
    if PANEL_PASSWORD:
        return hmac.compare_digest(p, PANEL_PASSWORD)
    return False


@app.before_request
def _require_login():
    if not AUTH_ENABLED:
        return
    if request.endpoint in ("login", "healthz", "static"):
        return
    if session.get("auth"):
        return
    return redirect(url_for("login", next=request.path))

# --- Источники: ключ -> (подпись, путь, редактируемый, тип, описание) ---
def _src(label, env, default, editable, kind, desc):
    return {"label": label, "path": os.environ.get(env, default),
            "editable": editable, "kind": kind, "desc": desc}

SOURCES = {
    "cs-block":  _src("CrowdSec · Blocklist", "CS_BLOCKLIST", "/data/blocklist.rsc",
                      False, "rsc", "Список блокировок CrowdSec (генерируется crowdsec-update.sh)."),
    "cs-white":  _src("CrowdSec · Whitelist", "CS_WHITELIST", "/data/whitelist.txt",
                      True, "plain", "IP/подсети, которые crowdsec-update.sh вычищает из blocklist.rsc."),
    "waf-block": _src("WAF · Blocklist", "WAF_BLOCKLIST", "/data/waf-blocked.rsc",
                      False, "rsc", "Список блокировок WAF (экспорт auto-block-suspicious.sh)."),
    "waf-white": _src("WAF · Whitelist", "WAF_WHITELIST", "/data/waf-whitelist.txt",
                      True, "plain", "IP, которые WAF никогда не блокирует."),
}
HISTORY_LOG = os.environ.get("HISTORY_LOG", "/data/history.log")
PANEL_TITLE = os.environ.get("PANEL_TITLE", "WAF / CrowdSec")

ADDR_RE = re.compile(r"address=([0-9a-fA-F:.]+(?:/\d+)?)")


def valid_entry(s):
    """IPv4/IPv6 адрес или подсеть."""
    s = s.strip()
    try:
        if "/" in s:
            ipaddress.ip_network(s, strict=False)
        else:
            ipaddress.ip_address(s)
        return s
    except ValueError:
        return None


def read_entries(src):
    """Вернуть список записей (строк) из файла источника."""
    path = src["path"]
    out = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if src["kind"] == "rsc":
                    for m in ADDR_RE.findall(line):
                        out.append(m)
                else:
                    # плоский файл: одна запись на строку
                    tok = line.split()[0] if line.split() else ""
                    if tok:
                        out.append(tok)
    except FileNotFoundError:
        return None  # отличаем "нет файла" от "пусто"
    # уникализируем, сохраняя порядок
    seen, uniq = set(), []
    for e in out:
        if e not in seen:
            seen.add(e); uniq.append(e)
    return uniq


def read_header(src):
    """Ведущий блок комментариев/пустых строк файла (до первой записи)."""
    lines = []
    try:
        with open(src["path"], encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.rstrip("\n")
                if s.strip() == "" or s.lstrip().startswith("#"):
                    lines.append(s)
                else:
                    break  # первая реальная запись — шапка закончилась
    except FileNotFoundError:
        return []
    return lines


def write_plain(src, entries, header=None):
    """Атомарно записать плоский список (вайтлист) с правами 644, сохранив шапку."""
    path = src["path"]
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    parts = []
    if header:
        parts.append("\n".join(header).rstrip("\n"))
    if entries:
        parts.append("\n".join(entries))
    content = ("\n".join(parts) + "\n") if parts else ""
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".wl-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)  # атомарный rename в том же каталоге
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def log_history(action, entry, key):
    try:
        with open(HISTORY_LOG, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S}\t{action}\t{key}\t{entry}\n")
    except OSError:
        pass


def counts():
    c = {}
    for k, s in SOURCES.items():
        e = read_entries(s)
        c[k] = ("—" if e is None else len(e))
    return c


# ----------------------------- Шаблоны --------------------------------------
BASE = """
<!doctype html><html lang=ru><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1">
<title>{{ title }}</title>
<style>
:root{--bg:#0b0f17;--panel:#121826;--panel2:#1a2234;--bd:#263146;--fg:#e6edf6;--muted:#8aa0bd;--accent:#4c8dff;--danger:#ff5d6c;--ok:#39d98a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
a{color:inherit;text-decoration:none}
header{display:flex;align-items:center;gap:26px;padding:16px 28px;border-bottom:1px solid var(--bd);background:#0d1220;position:sticky;top:0;z-index:5}
header .brand{font-weight:700;font-size:18px;letter-spacing:.3px}
nav{display:flex;gap:20px;flex-wrap:wrap}
nav a{color:var(--muted);padding:6px 2px;border-bottom:2px solid transparent}
nav a.active{color:var(--fg);border-bottom-color:var(--accent)}
nav a:hover{color:var(--fg)}
main{max-width:1100px;margin:28px auto;padding:0 20px}
h1{font-size:24px;margin:0 0 4px} .desc{color:var(--muted);margin:0 0 20px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--bd);border-radius:12px;padding:18px}
.card .n{font-size:30px;font-weight:700} .card .l{color:var(--muted);margin-top:4px}
.toolbar{display:flex;gap:10px;background:var(--panel);border:1px solid var(--bd);border-radius:12px;padding:16px;margin-bottom:14px;flex-wrap:wrap}
input[type=text]{background:var(--panel2);border:1px solid var(--bd);color:var(--fg);border-radius:9px;padding:10px 14px;min-width:240px;flex:1}
button{background:var(--accent);color:#fff;border:0;border-radius:9px;padding:10px 18px;font-weight:600;cursor:pointer}
button.ghost{background:var(--panel2);border:1px solid var(--bd);color:var(--fg)}
button.danger{background:transparent;border:1px solid var(--danger);color:var(--danger);padding:6px 12px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--bd);border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:12px 16px;border-bottom:1px solid var(--bd)}
th{color:var(--muted);font-size:13px;letter-spacing:.4px;text-transform:uppercase}
tr:last-child td{border-bottom:0} td.ip{font-family:ui-monospace,Menlo,Consolas,monospace}
.empty{color:var(--muted);padding:16px}
.flash{background:#13223a;border:1px solid var(--accent);border-radius:9px;padding:10px 14px;margin-bottom:14px}
.flash.err{background:#2a1620;border-color:var(--danger)}
.ro{color:var(--muted);font-size:13px}
.right{margin-left:auto}
</style></head><body>
<header>
  <div class="brand">🛡 {{ title }}</div>
  <nav>
    <a href="{{ url_for('overview') }}" class="{{ 'active' if tab=='overview' }}">Обзор</a>
    <a href="{{ url_for('show', key='cs-white') }}" class="{{ 'active' if tab=='cs-white' }}">CS Whitelist</a>
    <a href="{{ url_for('show', key='cs-block') }}" class="{{ 'active' if tab=='cs-block' }}">CS Blocklist</a>
    <a href="{{ url_for('show', key='waf-white') }}" class="{{ 'active' if tab=='waf-white' }}">WAF Whitelist</a>
    <a href="{{ url_for('show', key='waf-block') }}" class="{{ 'active' if tab=='waf-block' }}">WAF Blocklist</a>
    <a href="{{ url_for('mikrotik_page') }}" class="{{ 'active' if tab=='mikrotik' }}">MikroTik</a>
    <a href="{{ url_for('history') }}" class="{{ 'active' if tab=='history' }}">История</a>
  </nav>
  {% if auth %}<a href="{{ url_for('logout') }}" class="right" style="color:var(--muted)">Выход →</a>{% endif %}
</header>
<main>{{ body|safe }}</main></body></html>
"""

LOGIN = """
<!doctype html><html lang=ru><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1"><title>Вход · {{ title }}</title>
<style>
body{margin:0;background:#0b0f17;color:#e6edf6;font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;
  display:flex;min-height:100vh;align-items:center;justify-content:center}
.box{background:#121826;border:1px solid #263146;border-radius:14px;padding:30px;width:320px}
h1{font-size:20px;margin:0 0 18px} label{display:block;color:#8aa0bd;font-size:13px;margin:12px 0 6px}
input{width:100%;background:#1a2234;border:1px solid #263146;color:#e6edf6;border-radius:9px;padding:11px 14px}
button{width:100%;margin-top:18px;background:#4c8dff;color:#fff;border:0;border-radius:9px;padding:12px;font-weight:600;cursor:pointer}
.err{background:#2a1620;border:1px solid #ff5d6c;color:#ff8d98;border-radius:9px;padding:9px 12px;margin-bottom:12px;font-size:14px}
</style></head><body>
<form class="box" method="post">
  <h1>🛡 {{ title }}</h1>
  {% if err %}<div class="err">{{ err }}</div>{% endif %}
  <label>Логин</label><input name="user" autofocus autocomplete="username">
  <label>Пароль</label><input name="password" type="password" autocomplete="current-password">
  <button type="submit">Войти</button>
</form></body></html>
"""

OVERVIEW = """
<h1>Обзор</h1><p class="desc">Состояние списков CrowdSec и WAF (по файлам).</p>
<div class="cards">
{% for k,s in sources.items() %}
  <a class="card" href="{{ url_for('show', key=k) }}">
    <div class="n">{{ c[k] }}</div>
    <div class="l">{{ s.label }}{{ ' · только чтение' if not s.editable }}</div>
  </a>
{% endfor %}
</div>
"""

LIST_TPL = """
<h1>{{ s.label }} {% if entries is not none %}<span class="ro">({{ entries|length }})</span>{% endif %}</h1>
<p class="desc">{{ s.desc }}</p>
{% if msg %}<div class="flash {{ 'err' if err }}">{{ msg }}</div>{% endif %}
{% if s.editable %}
<form class="toolbar" method="post" action="{{ url_for('add', key=key) }}">
  <input type="text" name="entry" placeholder="1.2.3.4 или 10.0.0.0/24" autofocus>
  <button type="submit">Добавить</button>
</form>
{% endif %}
<form class="toolbar" method="get" action="{{ url_for('show', key=key) }}">
  <input type="text" name="q" value="{{ q }}" placeholder="поиск: 1.2.3 ...">
  <button type="submit" class="ghost">Искать</button>
  {% if q %}<a class="right"><button type="button" class="ghost" onclick="location='{{ url_for('show', key=key) }}'">Сброс</button></a>{% endif %}
</form>
{% if entries is none %}
  <div class="empty">Файл не найден: <code>{{ s.path }}</code></div>
{% elif rows %}
<table><thead><tr><th>IP / подсеть</th>{% if s.editable %}<th style="width:120px">Действие</th>{% endif %}</tr></thead><tbody>
{% for ip in rows %}
<tr><td class="ip">{{ ip }}</td>
{% if s.editable %}<td><form method="post" action="{{ url_for('remove', key=key) }}" onsubmit="return confirm('Удалить {{ ip }}?')">
  <input type="hidden" name="entry" value="{{ ip }}"><button class="danger">Удалить</button></form></td>{% endif %}
</tr>
{% endfor %}
</tbody></table>
<p class="ro" style="margin-top:12px">Показано {{ rows|length }} из {{ entries|length }}{{ ' (фильтр: '+q+')' if q }}</p>
{% else %}
  <div class="empty">{{ 'Ничего не найдено по фильтру.' if q else 'Пусто.' }}</div>
{% endif %}
"""

HISTORY_TPL = """
<h1>История</h1><p class="desc">Последние изменения вайт-листов через панель.</p>
{% if lines %}
<table><thead><tr><th>Время</th><th>Действие</th><th>Список</th><th>Запись</th></tr></thead><tbody>
{% for t,a,k,e in lines %}<tr><td>{{ t }}</td><td>{{ a }}</td><td>{{ k }}</td><td class="ip">{{ e }}</td></tr>{% endfor %}
</tbody></table>
{% else %}<div class="empty">Пока пусто.</div>{% endif %}
"""


def page(tab, body_html):
    return render_template_string(BASE, title=PANEL_TITLE, tab=tab, body=body_html,
                                  auth=AUTH_ENABLED)


@app.route("/login", methods=["GET", "POST"])
def login():
    if not AUTH_ENABLED:
        return redirect(url_for("overview"))
    err = None
    if request.method == "POST":
        u = (request.form.get("user") or "").strip()
        p = request.form.get("password") or ""
        if hmac.compare_digest(u, PANEL_USER) and _check_pw(p):
            session.permanent = True
            session["auth"] = True
            nxt = request.args.get("next") or url_for("overview")
            if not nxt.startswith("/"):  # защита от open redirect
                nxt = url_for("overview")
            return redirect(nxt)
        err = "Неверный логин или пароль"
    return render_template_string(LOGIN, title=PANEL_TITLE, err=err)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login") if AUTH_ENABLED else url_for("overview"))


@app.route("/")
def overview():
    body = render_template_string(OVERVIEW, sources=SOURCES, c=counts())
    return page("overview", body)


@app.route("/list/<key>")
def show(key):
    s = SOURCES.get(key)
    if not s:
        abort(404)
    q = (request.args.get("q") or "").strip()
    entries = read_entries(s)
    rows = entries
    if entries is not None and q:
        rows = [e for e in entries if q in e]
    msg = request.args.get("msg"); err = request.args.get("err")
    body = render_template_string(LIST_TPL, s=s, key=key, entries=entries,
                                  rows=rows, q=q, msg=msg, err=err)
    return page(key, body)


@app.route("/list/<key>/add", methods=["POST"])
def add(key):
    s = SOURCES.get(key)
    if not s or not s["editable"]:
        abort(404)
    raw = (request.form.get("entry") or "").strip()
    v = valid_entry(raw)
    if not v:
        return redirect(url_for("show", key=key, msg=f"Неверный IP/подсеть: {raw}", err=1))
    entries = read_entries(s) or []
    if v in entries:
        return redirect(url_for("show", key=key, msg=f"{v} уже в списке"))
    entries.append(v)
    write_plain(s, entries, read_header(s))
    log_history("add", v, key)
    return redirect(url_for("show", key=key, msg=f"Добавлено: {v}"))


@app.route("/list/<key>/remove", methods=["POST"])
def remove(key):
    s = SOURCES.get(key)
    if not s or not s["editable"]:
        abort(404)
    raw = (request.form.get("entry") or "").strip()
    entries = read_entries(s)
    if entries is None or raw not in entries:
        return redirect(url_for("show", key=key, msg=f"Нет в списке: {raw}", err=1))
    entries = [e for e in entries if e != raw]
    write_plain(s, entries, read_header(s))
    log_history("remove", raw, key)
    return redirect(url_for("show", key=key, msg=f"Удалено: {raw}"))


@app.route("/history")
def history():
    lines = []
    try:
        with open(HISTORY_LOG, encoding="utf-8", errors="replace") as f:
            for line in f.readlines()[-300:][::-1]:
                p = line.rstrip("\n").split("\t")
                if len(p) == 4:
                    lines.append(p)
    except FileNotFoundError:
        pass
    return page("history", render_template_string(HISTORY_TPL, lines=lines))


# =============================== MikroTik ===================================
MT_SOURCE_FILES = {"cs": "cs-block", "waf": "waf-block"}  # что заливать

MT_LIST = """
<h1>MikroTik <span class="ro">({{ routers|length }})</span></h1>
<p class="desc">Роутеры и ручной пуш списков в address-list. Пуш — по кнопке.</p>
{% if msg %}<div class="flash {{ 'err' if err }}">{{ msg }}</div>{% endif %}
<p><a href="{{ url_for('router_form') }}"><button>+ Добавить роутер</button></a></p>
{% if routers %}
<table><thead><tr><th>Имя</th><th>Хост</th><th>Способ</th><th>address-list</th><th>Статус</th><th style="width:360px">Действия</th></tr></thead><tbody>
{% for r in routers %}
<tr>
  <td>{{ r.name }}</td><td class="ip">{{ r.host }}:{{ r.port }}</td>
  <td>{{ 'SSH' if r.method=='ssh' else 'API' }}</td><td class="ip">{{ r.address_list }}</td>
  <td>{{ 'вкл' if r.enabled else 'выкл' }}</td>
  <td style="white-space:nowrap">
    <form style="display:inline" method="post" action="{{ url_for('router_test', rid=r.id) }}"><button class="ghost">Тест</button></form>
    <a href="{{ url_for('router_addrlist', rid=r.id) }}"><button type="button" class="ghost">Список</button></a>
    <form style="display:inline" method="post" action="{{ url_for('router_push', rid=r.id, source='cs') }}"><button class="ghost">Push CS</button></form>
    <form style="display:inline" method="post" action="{{ url_for('router_push', rid=r.id, source='waf') }}"><button class="ghost">Push WAF</button></form>
    <a href="{{ url_for('router_form', rid=r.id) }}"><button type="button" class="ghost">✎</button></a>
    <form style="display:inline" method="post" action="{{ url_for('router_delete', rid=r.id) }}" onsubmit="return confirm('Удалить роутер {{ r.name }}?')"><button class="danger">✕</button></form>
  </td>
</tr>
{% endfor %}
</tbody></table>
{% else %}<div class="empty">Роутеров нет. Добавьте первый.</div>{% endif %}
"""

MT_FORM = """
<h1>{{ 'Изменить' if r else 'Новый' }} роутер</h1>
{% if msg %}<div class="flash err">{{ msg }}</div>{% endif %}
<form method="post" class="card" style="max-width:560px">
<label>Имя</label><input type=text name=name value="{{ r.name if r }}" required>
<div style="display:flex;gap:10px">
  <div style="flex:2"><label>Хост / IP</label><input type=text name=host value="{{ r.host if r }}" required></div>
  <div style="flex:1"><label>Порт</label><input type=text name=port value="{{ r.port if r else 22 }}"></div>
</div>
<label>Способ</label>
<select name=method>
  <option value=ssh {{ 'selected' if r and r.method=='ssh' }}>SSH (scp + import)</option>
  <option value=api {{ 'selected' if r and r.method=='api' }}>REST API (RouterOS v7, https)</option>
</select>
<label>Пользователь</label><input type=text name=username value="{{ r.username if r }}">
<label>Пароль / токен {{ '(пусто — оставить прежний)' if r }}</label>
<input type=password name=secret autocomplete=new-password>
<label>Путь к SSH-ключу (необязательно, вместо пароля; для SSH)</label>
<input type=text name=key_path value="{{ r.key_path if r }}" placeholder="/data/keys/mikrotik_id_rsa">
<label>Имя address-list на роутере</label>
<input type=text name=address_list value="{{ r.address_list if r else 'waf_blacklist' }}">
<label><input type=checkbox name=verify_tls {{ 'checked' if r and r.verify_tls }}> проверять TLS-сертификат (API)</label>
<label><input type=checkbox name=enabled {{ 'checked' if (not r) or r.enabled }}> включён</label>
<div style="margin-top:16px"><button type=submit>Сохранить</button>
  <a href="{{ url_for('mikrotik_page') }}"><button type=button class=ghost>Отмена</button></a></div>
</form>
<style>select{background:var(--panel2);border:1px solid var(--bd);color:var(--fg);border-radius:9px;padding:10px 14px;width:100%}
.card label{display:block;color:var(--muted);font-size:13px;margin:12px 0 6px}</style>
"""

MT_ADDRLIST = """
<h1>{{ r.name }} · address-list <span class="ro">{{ listname }}</span></h1>
<p><a href="{{ url_for('mikrotik_page') }}">← к роутерам</a></p>
{% if err %}<div class="flash err">{{ err }}</div>{% endif %}
{% if items is not none %}
<p class="desc">Записей на роутере: {{ items|length }}</p>
{% if items %}
<table><thead><tr><th>Адрес</th><th>Timeout</th><th style="width:120px">Действие</th></tr></thead><tbody>
{% for it in items %}
<tr><td class="ip">{{ it.address }}</td><td>{{ it.timeout }}</td>
<td><form method="post" action="{{ url_for('router_remove', rid=r.id) }}" onsubmit="return confirm('Снять {{ it.address }}?')">
<input type=hidden name=address value="{{ it.address }}"><button class="danger">Снять</button></form></td></tr>
{% endfor %}
</tbody></table>
{% else %}<div class="empty">Список пуст.</div>{% endif %}
{% endif %}
"""

MT_JOB = """
<h1>Пуш на {{ r.name }}</h1>
<p><a href="{{ url_for('mikrotik_page') }}">← к роутерам</a></p>
<div class="card" id="box"><div id="st">Запуск…</div><div class="ro" id="pr" style="margin-top:8px"></div></div>
<script>
const jid="{{ job_id }}";
async function poll(){
  const r=await fetch("{{ url_for('router_job', job_id='JID') }}".replace('JID',jid));
  const j=await r.json();
  const st=document.getElementById('st'), pr=document.getElementById('pr');
  if(j.status==='running'){ st.textContent='Идёт пуш…'; pr.textContent=(j.total? (j.done+'/'+j.total+', ошибок '+j.errors):'подключение/импорт…'); setTimeout(poll,1200); }
  else if(j.status==='done'){ st.textContent='✓ Готово'; pr.textContent=j.log||''; }
  else if(j.status==='error'){ st.textContent='✗ Ошибка'; pr.textContent=j.log||''; }
  else { st.textContent='нет данных о задаче'; }
}
poll();
</script>
"""


def _form_router():
    f = request.form
    return {
        "name": (f.get("name") or "").strip(), "host": (f.get("host") or "").strip(),
        "port": (f.get("port") or "22").strip() or "22", "method": f.get("method", "ssh"),
        "username": (f.get("username") or "").strip(),
        "secret_kind": "token" if f.get("method") == "api" else "password",
        "key_path": (f.get("key_path") or "").strip(),
        "address_list": (f.get("address_list") or "waf_blacklist").strip(),
        "verify_tls": bool(f.get("verify_tls")), "enabled": bool(f.get("enabled")),
    }


@app.route("/mikrotik")
def mikrotik_page():
    return page("mikrotik", render_template_string(
        MT_LIST, routers=db.list_routers(),
        msg=request.args.get("msg"), err=request.args.get("err")))


@app.route("/mikrotik/router", methods=["GET", "POST"])
@app.route("/mikrotik/router/<int:rid>", methods=["GET", "POST"])
def router_form(rid=None):
    r = db.get_router(rid) if rid else None
    if request.method == "POST":
        data = _form_router()
        if not data["name"] or not data["host"]:
            return page("mikrotik", render_template_string(MT_FORM, r=r or data, msg="Имя и хост обязательны"))
        secret = request.form.get("secret") or ""
        if rid:
            db.update_router(rid, data, secret if secret else None)
        else:
            db.add_router(data, secret)
        return redirect(url_for("mikrotik_page", msg="Сохранено"))
    return page("mikrotik", render_template_string(MT_FORM, r=r, msg=None))


@app.route("/mikrotik/router/<int:rid>/delete", methods=["POST"])
def router_delete(rid):
    db.delete_router(rid)
    return redirect(url_for("mikrotik_page", msg="Роутер удалён"))


@app.route("/mikrotik/router/<int:rid>/test", methods=["POST"])
def router_test(rid):
    r = db.get_router(rid) or abort(404)
    ok, info = mikrotik.test(r, db.get_secret(rid))
    return redirect(url_for("mikrotik_page",
                            msg=("✓ " if ok else "✗ ") + r["name"] + ": " + info[:200],
                            err=None if ok else 1))


@app.route("/mikrotik/router/<int:rid>/list")
def router_addrlist(rid):
    r = db.get_router(rid) or abort(404)
    items, err = mikrotik.list_addrlist(r, db.get_secret(rid))
    return page("mikrotik", render_template_string(
        MT_ADDRLIST, r=r, listname=r["address_list"], items=items, err=err))


@app.route("/mikrotik/router/<int:rid>/remove", methods=["POST"])
def router_remove(rid):
    r = db.get_router(rid) or abort(404)
    addr = (request.form.get("address") or "").strip()
    ok, info = mikrotik.remove_addr(r, db.get_secret(rid), addr)
    return redirect(url_for("router_addrlist", rid=rid))


@app.route("/mikrotik/router/<int:rid>/push/<source>", methods=["POST"])
def router_push(rid, source):
    r = db.get_router(rid) or abort(404)
    key = MT_SOURCE_FILES.get(source)
    if not key:
        abort(404)
    path = SOURCES[key]["path"]
    if not os.path.isfile(path):
        return redirect(url_for("mikrotik_page", msg=f"Нет файла для пуша: {path}", err=1))
    job_id = mikrotik.start_push(rid, path, r["address_list"])
    return page("mikrotik", render_template_string(MT_JOB, r=r, job_id=job_id))


@app.route("/mikrotik/job/<job_id>")
def router_job(job_id):
    return jsonify(mikrotik.get_job(job_id))


@app.route("/healthz")
def healthz():
    return {"ok": True, "counts": counts()}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
