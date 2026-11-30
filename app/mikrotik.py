"""Подключение к MikroTik: SSH (scp+import) и REST API (RouterOS v7).
Операции: test, list_addrlist, remove_addr, push_file. Пуш — в фоне, с прогрессом.
"""
import os
import re
import uuid
import shlex
import threading
import subprocess
import tempfile

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

import db

ADDR_RE = re.compile(r"address=([0-9a-fA-F:.]+(?:/\d+)?)")
TO_RE = re.compile(r"timeout=([0-9hmsdw:]+)")
CM_RE = re.compile(r'comment=("?)([^"\n]*)\1')

SSH_OPTS = ["-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=5", "-o", "NumberOfPasswordPrompts=1"]


# ------------------------------- Разбор .rsc --------------------------------
def parse_rsc(path):
    """Список {address,timeout,comment} из .rsc/плоского файла."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                # нужны только add-строки: пропускаем пустые, комментарии и
                # :do{...remove...} обёртки
                if not s or s.startswith("#") or "remove" in s:
                    continue
                m = ADDR_RE.search(s)
                if not m:
                    # плоский файл: одна запись на строку
                    tok = s.split()[0] if s.split() else ""
                    try:
                        import ipaddress
                        ipaddress.ip_network(tok, strict=False)
                        out.append({"address": tok, "timeout": "", "comment": ""})
                    except Exception:
                        pass
                    continue
                to = TO_RE.search(s)
                cm = CM_RE.search(s)
                out.append({"address": m.group(1),
                            "timeout": to.group(1) if to else "",
                            "comment": cm.group(2) if cm else ""})
    except FileNotFoundError:
        return []
    # уникализируем по адресу
    seen, uniq = set(), []
    for e in out:
        if e["address"] not in seen:
            seen.add(e["address"]); uniq.append(e)
    return uniq


# ------------------------------- SSH ----------------------------------------
def _ssh_base(router, secret):
    host = f'{router["username"]}@{router["host"]}'
    pre, opts = [], ["-p", str(router["port"]), *SSH_OPTS]
    if router.get("key_path"):
        opts = ["-i", router["key_path"], "-o", "BatchMode=yes", *opts]
    elif secret:
        pre = ["sshpass", "-e"]  # пароль через env SSHPASS
    return pre, opts, host


def _run(cmd, env=None, input_data=None, timeout=120):
    try:
        p = subprocess.run(cmd, env=env, input=input_data, capture_output=True,
                           text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "таймаут выполнения"
    except FileNotFoundError as e:
        return 127, f"нет утилиты: {e}"


def ssh_cmd(router, secret, command, timeout=120):
    pre, opts, host = _ssh_base(router, secret)
    env = dict(os.environ)
    if secret and not router.get("key_path"):
        env["SSHPASS"] = secret
    return _run([*pre, "ssh", *opts, host, command], env=env, timeout=timeout)


def ssh_scp(router, secret, local, remote):
    pre, opts, host = _ssh_base(router, secret)
    # scp: -O legacy-протокол (нужен для RouterOS); порт через -P
    scp_opts = ["-O", "-P", str(router["port"]), *SSH_OPTS]
    if router.get("key_path"):
        scp_opts = ["-i", router["key_path"], "-o", "BatchMode=yes", *scp_opts]
    env = dict(os.environ)
    if secret and not router.get("key_path"):
        env["SSHPASS"] = secret
    dest = f'{router["username"]}@{router["host"]}:{remote}'
    return _run([*pre, "scp", *scp_opts, local, dest], env=env, timeout=180)


# ------------------------------- API (REST v7) ------------------------------
def _api(router, secret):
    # RouterOS REST работает по HTTPS (www-ssl). Порт задаётся в настройках роутера.
    base = f'https://{router["host"]}:{router["port"]}/rest'
    return base, (router["username"], secret), bool(router.get("verify_tls"))


def api_get(router, secret, path, params=None):
    base, auth, verify = _api(router, secret)
    return requests.get(base + path, auth=auth, params=params, verify=verify, timeout=15)


# ------------------------------- Операции -----------------------------------
def test(router, secret):
    if router["method"] == "ssh":
        rc, out = ssh_cmd(router, secret, "/system identity print")
        return (rc == 0 and bool(out.strip()), out.strip() or "нет ответа")
    else:
        try:
            r = api_get(router, secret, "/system/identity")
            if r.ok:
                return True, str(r.json())
            return False, f"HTTP {r.status_code}: {r.text[:200]}"
        except Exception as e:
            return False, str(e)


def list_addrlist(router, secret, list_name=None):
    ln = list_name or router["address_list"]
    if router["method"] == "ssh":
        rc, out = ssh_cmd(router, secret,
                          f"/ip firewall address-list print terse where list={ln}")
        if rc != 0:
            return None, out.strip()
        items = []
        for line in out.splitlines():
            m = ADDR_RE.search(line)
            if m:
                to = TO_RE.search(line)
                items.append({"address": m.group(1), "timeout": to.group(1) if to else ""})
        return items, None
    else:
        try:
            r = api_get(router, secret, "/ip/firewall/address-list",
                        params={"list": ln})
            if not r.ok:
                return None, f"HTTP {r.status_code}: {r.text[:200]}"
            return [{"address": x.get("address", ""), "timeout": x.get("timeout", ""),
                     "id": x.get(".id", "")} for x in r.json()], None
        except Exception as e:
            return None, str(e)


def remove_addr(router, secret, address, list_name=None):
    ln = list_name or router["address_list"]
    if router["method"] == "ssh":
        rc, out = ssh_cmd(router, secret,
            f"/ip firewall address-list remove [find list={ln} address={address}]")
        return rc == 0, out.strip()
    else:
        base, auth, verify = _api(router, secret)
        try:
            r = requests.get(base + "/ip/firewall/address-list", auth=auth, verify=verify,
                             params={"list": ln, "address": address}, timeout=15)
            if not r.ok:
                return False, f"HTTP {r.status_code}"
            ids = [x.get(".id") for x in r.json() if x.get(".id")]
            for i in ids:
                requests.delete(f"{base}/ip/firewall/address-list/{i}", auth=auth,
                                verify=verify, timeout=15)
            return True, f"удалено записей: {len(ids)}"
        except Exception as e:
            return False, str(e)


# ------------------------------- Фоновый пуш --------------------------------
JOBS = {}
_jlock = threading.Lock()


def _set(job_id, **kw):
    with _jlock:
        JOBS.setdefault(job_id, {}).update(kw)


def get_job(job_id):
    with _jlock:
        return dict(JOBS.get(job_id, {}))


def start_push(rid, filepath, list_name=None):
    job_id = uuid.uuid4().hex[:12]
    _set(job_id, status="running", done=0, total=0, errors=0, log="", rid=rid)
    t = threading.Thread(target=_push_worker, args=(job_id, rid, filepath, list_name), daemon=True)
    t.start()
    return job_id


def _push_worker(job_id, rid, filepath, list_name):
    try:
        _push_run(job_id, rid, filepath, list_name)
    except Exception as e:
        _set(job_id, status="error", log=f"сбой пуша: {e}")


def _push_run(job_id, rid, filepath, list_name):
    router = db.get_router(rid)
    secret = db.get_secret(rid)
    if not router:
        _set(job_id, status="error", log="роутер не найден"); return
    if not os.path.isfile(filepath):
        _set(job_id, status="error", log=f"нет файла: {filepath}"); return

    if router["method"] == "ssh":
        # scp файла на роутер + /import — быстро для больших списков
        remote = "panel_push.rsc"
        rc, out = ssh_scp(router, secret, filepath, remote)
        if rc != 0:
            _set(job_id, status="error", log="scp не удался: " + out.strip()[:300]); return
        rc, out = ssh_cmd(router, secret, f"/import file-name={remote}", timeout=300)
        ssh_cmd(router, secret, f"/file remove {remote}", timeout=30)
        if rc == 0:
            _set(job_id, status="done", log="импортировано (scp+import)")
        else:
            _set(job_id, status="error", log="ошибка import: " + out.strip()[:300])
        return

    # API: разбираем адреса и добавляем по одному
    ln = list_name or router["address_list"]
    entries = parse_rsc(filepath)
    base, auth, verify = _api(router, secret)
    total = len(entries); done = 0; errors = 0
    _set(job_id, total=total)
    for e in entries:
        payload = {"list": ln, "address": e["address"], "comment": e["comment"] or "panel"}
        if e["timeout"]:
            payload["timeout"] = e["timeout"]
        try:
            r = requests.put(base + "/ip/firewall/address-list", json=payload,
                             auth=auth, verify=verify, timeout=15)
            if not r.ok and "already" not in r.text.lower():
                errors += 1
        except Exception:
            errors += 1
        done += 1
        if done % 25 == 0 or done == total:
            _set(job_id, done=done, errors=errors)
    _set(job_id, status="done", done=done, errors=errors,
         log=f"добавлено {done-errors}/{total}, ошибок {errors}")
