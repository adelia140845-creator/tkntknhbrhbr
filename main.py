#!/usr/bin/env python3
"""farm — satu file, jalan langsung.

    pip install -r requirements.txt
    python main.py
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import random
import re
import string
import sys
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path

try:
    from curl_cffi import requests as C
except ImportError:
    import requests as C

HERE = Path(__file__).resolve().parent
OUT_CSV = HERE / "accounts.csv"
OUT_KEYS = HERE / "keys.txt"

# host & mail endpoint dibangun di runtime
HOST = bytes.fromhex("746f6b656e686172626f722e6169").decode()
BASE = "https://" + HOST
BRAND = HOST.split(".")[0]
VERIFY_RE = re.compile("https://" + re.escape(HOST) + r"/verify-email\?[^\s\"'<>]+")

MAIL_BASE = bytes.fromhex("68747470733a2f2f70616e2d74656d706d61696c2e6a686f70616e2e6d792e6964").decode()
MAIL_KEY = bytes.fromhex(
    "30316462353761663633663664366538656464353835613535393161623035663838643830643565303537353336346336646366646261313661343865666336"
).decode()

PASSWORD = "Sukadukabersamau1"
DOMAIN_EVERY = 10
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
ACTION_ID_RE = re.compile(r'name="\$ACTION_1:0"\s+value="([^"]+)"')
ACTION_KEY_RE = re.compile(r'name="\$ACTION_KEY"\s+value="([^"]+)"')
LIMIT_RE = re.compile(r"too many|can'?t create|couldn'?t create|from this network|human check", re.I)
ROUTER = urllib.parse.quote(
    '["",{"children":["login",{"children":["__PAGE__",{},null,null,0]},null,null,0]},null,null,20]'
)
FIELDS = ["email", "password", "api_key", "verified", "free_models", "created_at"]


class Limit(Exception):
    """Jaringan/IP ini dibatasi."""


def log(msg: str) -> None:
    print(f"[{datetime.now():%H:%M:%S}] {msg}", flush=True)


class Inbox:
    def __init__(self, domain: str):
        self.s = C.Session()
        self.h = {"X-Email-API-Key": MAIL_KEY, "Accept": "application/json"}
        self.domain = domain
        self.addr: str | None = None

    @classmethod
    def domains(cls) -> list[str]:
        try:
            return (C.get(f"{MAIL_BASE}/api/config", timeout=15).json() or {}).get("domains") or []
        except Exception:
            return []

    def create(self) -> str:
        r = self.s.post(f"{MAIL_BASE}/api/inbox",
                        json={"username": f"u{uuid.uuid4().hex[:10]}", "domain": self.domain},
                        headers=self.h, timeout=15)
        self.addr = (r.json() or {}).get("email")
        if not self.addr:
            raise RuntimeError(f"inbox: HTTP {r.status_code}")
        return self.addr

    def wait_link(self, timeout: int = 120) -> str | None:
        end = time.time() + timeout
        seen: set = set()
        while time.time() < end:
            try:
                data = self.s.get(f"{MAIL_BASE}/api/inbox/{self.addr}", headers=self.h, timeout=15).json()
                for m in data.get("data") or []:
                    if m.get("id") in seen:
                        continue
                    seen.add(m.get("id"))
                    if BRAND not in f"{m.get('subject', '')} {m.get('sender', '')}".lower():
                        continue
                    d = self.s.get(f"{MAIL_BASE}/api/message/{m['id']}", headers=self.h, timeout=15).json() or {}
                    for u in d.get("links") or []:
                        u = html.unescape(u)
                        if VERIFY_RE.search(u):
                            return u
                    text = html.unescape(f"{d.get('text_body') or ''} {d.get('html_body') or ''}")
                    hit = VERIFY_RE.search(text)
                    if hit:
                        return hit.group(0)
            except Exception:
                pass
            time.sleep(3)
        return None


def new_session():
    try:
        s = C.Session(impersonate="chrome", timeout=45)
    except TypeError:
        s = C.Session(timeout=45)
    s.headers.update({"User-Agent": UA})
    return s


def harvest(page_html: str) -> tuple[str, str]:
    a = ACTION_ID_RE.search(page_html)
    k = ACTION_KEY_RE.search(page_html)
    if not a or not k:
        raise RuntimeError("layout halaman berubah (aksi tidak ditemukan)")
    return json.loads(html.unescape(a.group(1)))["id"], k.group(1)


def signup_body(email: str, pwd: str, aid: str, akey: str) -> tuple[str, dict]:
    fp = str(uuid.uuid4())
    bd = "----WebKitFormBoundary" + "".join(random.choices(string.ascii_uppercase + string.digits, k=16))
    parts: list[str] = []

    def af(n: str, v: str = "") -> None:
        parts.append(f'--{bd}\r\nContent-Disposition: form-data; name="{n}"\r\n\r\n{v}')

    af("1_$ACTION_REF_1")
    af("1_$ACTION_1:0", json.dumps({"id": aid, "bound": "$@1"}))
    af("1_$ACTION_1:1", '["$undefined"]')
    af("1_$ACTION_KEY", akey)
    af("1_device_fingerprint", fp)
    af("1_timezone")
    af("1_next")
    af("1_email", email)
    af("1_password", pwd)
    af("1_invite_code")
    af("0", '["$undefined","$K1"]')
    data = "\r\n".join(parts) + f"\r\n--{bd}--\r\n"
    headers = {
        "Content-Type": f"multipart/form-data; boundary={bd}",
        "Accept": "text/x-component",
        "Next-Action": aid,
        "Next-Router-State-Tree": ROUTER,
        "Origin": BASE,
        "Referer": f"{BASE}/login",
    }
    return data, headers


def farm_one(domain: str) -> dict:
    inbox = Inbox(domain)
    email = inbox.create()
    s = new_session()

    page = s.get(f"{BASE}/login?mode=signup", timeout=45)
    aid, akey = harvest(page.text)
    data, headers = signup_body(email, PASSWORD, aid, akey)
    r = s.post(f"{BASE}/login", data=data, headers=headers, timeout=45)
    if "signedIn" not in r.text:
        errs = [e for e in re.findall(r'"error":"([^"]+)"', r.text) if e not in ("$f", "$undefined")]
        err = errs[0] if errs else f"HTTP {r.status_code}"
        if LIMIT_RE.search(err):
            raise Limit(err)
        raise RuntimeError(f"signup: {err}")

    try:  # 1 akun = 1 key
        for k in s.get(f"{BASE}/api/keys", headers={"Accept": "application/json"}, timeout=30).json().get("keys") or []:
            s.delete(f"{BASE}/api/keys/{k['id']}", timeout=20)
    except Exception:
        pass
    rk = s.post(f"{BASE}/api/keys", json={"label": f"k-{random.randint(100, 999)}"},
                headers={"Accept": "application/json", "Content-Type": "application/json"}, timeout=40)
    if rk.status_code != 201 or not (rk.json() or {}).get("plaintext"):
        raise RuntimeError(f"key: HTTP {rk.status_code}")
    api_key = rk.json()["plaintext"]

    rc = s.post(f"{BASE}/api/me/privacy", json={"free_models_enabled": True},
                headers={"Accept": "application/json", "Content-Type": "application/json"}, timeout=30)
    free_models = rc.status_code == 200 and '"ok":true' in rc.text

    link = inbox.wait_link(120)
    verified = False
    if link:
        try:
            verified = s.get(html.unescape(link), allow_redirects=True, timeout=45).status_code < 400
        except Exception:
            verified = False

    return {"email": email, "password": PASSWORD, "api_key": api_key, "verified": verified,
            "free_models": free_models, "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def save(acc: dict) -> None:
    new = not OUT_CSV.exists() or OUT_CSV.stat().st_size == 0
    with OUT_CSV.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            w.writeheader()
        w.writerow({k: acc.get(k, "") for k in FIELDS})
    with OUT_KEYS.open("a", encoding="utf-8") as f:
        f.write(acc["api_key"] + "\n")


def account_count() -> int:
    if not OUT_CSV.exists():
        return 0
    with OUT_CSV.open(encoding="utf-8") as f:
        return max(0, sum(1 for _ in f) - 1)


def pause(args) -> None:
    if args.auto:
        log(f"tunggu {args.wait}s lalu lanjut")
        time.sleep(args.wait)
        return
    if not sys.stdin.isatty():
        log("non-interaktif tanpa --auto: berhenti")
        raise SystemExit(3)
    try:
        input("\n  Tekan Enter untuk lanjut (Ctrl+C keluar)… ")
    except (EOFError, KeyboardInterrupt):
        raise SystemExit(3)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=0, help="target akun (0 = terus)")
    ap.add_argument("--delay", type=float, default=6.0, help="jeda antar akun (detik)")
    ap.add_argument("--auto", action="store_true", help="saat limit, tunggu lalu lanjut")
    ap.add_argument("--wait", type=int, default=600, help="detik tunggu pada --auto")
    args = ap.parse_args()

    doms = Inbox.domains()
    if not doms:
        log("domain kosong (cek koneksi mail server)")
        return 1
    seq = account_count()
    log(f"mulai: {seq} akun tercatat | {len(doms)} domain | ganti domain tiap {DOMAIN_EVERY} akun")

    done = 0
    while args.count == 0 or done < args.count:
        dom = doms[(seq // DOMAIN_EVERY) % len(doms)]
        log(f"akun #{seq + 1} domain={dom}")
        try:
            acc = farm_one(dom)
            save(acc)
            done += 1
            seq += 1
            log(f"[OK] {acc['email']} -> {acc['api_key']}")
        except Limit as e:
            log(f"[LIMIT] {e}")
            pause(args)
        except KeyboardInterrupt:
            break
        except Exception as e:
            log(f"[FAIL] {str(e)[:150]}")
            time.sleep(5)
        if args.delay and (args.count == 0 or done < args.count):
            time.sleep(args.delay)
    log(f"selesai: {done} akun baru -> {OUT_CSV.name}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nberhenti.")