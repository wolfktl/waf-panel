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
from flask import Flask, request, redirect, url_for, render_template_string, abort, session
from werkzeug.security import check_password_hash

app = Flask(__name__)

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
    <a href="{{ url_for('history') }}" class="{{ 'active' if tab=='history' }}">История</a>
  </nav>
  {% if auth %}<a href="{{ url_for('logout') }}" class="right" style="color:var(--muted)">Выход →</a>{% endif %}
</header>
<main>{{ body }}</main></body></html>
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


@app.route("/healthz")
def healthz():
    return {"ok": True, "counts": counts()}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
