#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
just2trade.py
Скрипт проверки доступности зеркал Just2Trade (J2T).

Функции:
- Проверка DNS, TCP, TLS/SSL и HTTP.
- Поддержка HEAD или GET запроса.
- Проверка срока действия сертификата.
- Параллельная обработка нескольких URL.
- Вывод в консоль + сохранение отчёта в JSON/CSV.
"""

import argparse
import socket
import ssl
import time
import requests
import json
import csv
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse


# Список зеркал по умолчанию
DEFAULT_URLS = [
    "https://just2trade.online/",
    "https://j2t.com/",
    "https://j2t.tech/",
    "https://j2t.io/",
    "https://j2t.global/",
    "https://j2t.pro/"
]


def dns_check(host, timeout=2):
    """Резолвинг DNS"""
    start = time.time()
    try:
        infos = socket.getaddrinfo(host, None)
        ips = list({info[4][0] for info in infos})
        return {"ok": True, "ips": ips, "ms": int((time.time() - start) * 1000)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def tcp_check(host, port=443, timeout=3):
    """Проверка TCP соединения"""
    start = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"ok": True, "ms": int((time.time() - start) * 1000)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def tls_check(host, port=443, timeout=5):
    """Проверка SSL сертификата"""
    start = time.time()
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                exp = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
                days_left = (exp - datetime.utcnow()).days
                return {
                    "ok": True,
                    "ms": int((time.time() - start) * 1000),
                    "expiry_days": days_left,
                    "issuer": dict(x[0] for x in cert.get('issuer', ())).get('organizationName', ''),
                    "san": [x[1] for x in cert.get('subjectAltName', ())]
                }
    except Exception as e:
        return {"ok": False, "error": str(e)}


def http_check(url, method="head", timeout=5, signature=None, user_agent=None, proxy=None):
    """HTTP запрос (HEAD/GET)"""
    headers = {"User-Agent": user_agent or "J2T-Monitor/1.0"}
    proxies = {"http": proxy, "https": proxy} if proxy else None
    start = time.time()
    try:
        if method.lower() == "get" or signature:
            resp = requests.get(url, headers=headers, timeout=timeout, proxies=proxies, allow_redirects=True)
        else:
            resp = requests.head(url, headers=headers, timeout=timeout, proxies=proxies, allow_redirects=True)
        ms = int((time.time() - start) * 1000)
        body_ok = True
        if signature:
            body_ok = signature in resp.text
        return {
            "ok": resp.status_code < 600 and body_ok,
            "status": resp.status_code,
            "ms": ms,
            "final_url": resp.url,
            "body_ok": body_ok
        }
    except Exception as e:
        return {"ok": False, "error": str(e)}


def check_url(url, args):
    """Комплексная проверка URL"""
    result = {
        "url": url,
        "status": "DOWN",
        "checked_at": datetime.utcnow().isoformat() + "Z",
        "notes": []
    }
    parsed = urlparse(url)
    host = parsed.hostname

    # DNS
    dns = dns_check(host, args.timeout_dns)
    if not dns["ok"]:
        result["notes"].append("dns_fail")
        return result
    result["dns_ms"] = dns["ms"]
    result["ip_addrs"] = dns["ips"]

    # TCP
    tcp = tcp_check(host, 443, args.timeout_tcp)
    if not tcp["ok"]:
        result["notes"].append("tcp_fail")
        return result
    result["tcp_ms"] = tcp["ms"]

    # TLS
    tls = tls_check(host, 443, args.timeout_tls)
    if not tls["ok"]:
        result["notes"].append("tls_fail")
        return result
    result["tls_ms"] = tls["ms"]
    result["ssl_days"] = tls["expiry_days"]
    result["ssl_issuer"] = tls["issuer"]
    result["ssl_san"] = tls["san"]

    # HTTP
    http = http_check(url, args.method, args.timeout_http, args.signature, args.user_agent, args.proxy)
    if not http["ok"]:
        result["notes"].append("http_fail")
        return result
    result["http_ms"] = http["ms"]
    result["http_status"] = http.get("status")
    result["final_url"] = http.get("final_url")

    # Итоговый статус
    result["status"] = "UP"
    if result.get("ssl_days", 9999) <= args.warn_ssl_days:
        result["status"] = "DEGRADED"
        result["notes"].append("ssl_expiring")
    if result["http_ms"] > 3000:
        result["status"] = "DEGRADED"
        result["notes"].append("slow_http")
    if not http.get("body_ok", True):
        result["status"] = "DEGRADED"
        result["notes"].append("signature_missing")

    return result


def main():
    parser = argparse.ArgumentParser(description="Проверка доступности зеркал Just2Trade (J2T)")
    parser.add_argument("--urls", nargs="+", help="Список URL для проверки")
    parser.add_argument("--method", default="head", choices=["head", "get"], help="Метод HTTP запроса")
    parser.add_argument("--signature", help="Проверка наличия строки в теле ответа")
    parser.add_argument("--timeout-dns", type=int, default=2)
    parser.add_argument("--timeout-tcp", type=int, default=3)
    parser.add_argument("--timeout-tls", type=int, default=5)
    parser.add_argument("--timeout-http", type=int, default=5)
    parser.add_argument("--warn-ssl-days", type=int, default=14, help="Порог дней до окончания SSL")
    parser.add_argument("--workers", type=int, default=6, help="Количество потоков")
    parser.add_argument("--out-json", help="Сохранить отчёт в JSON")
    parser.add_argument("--out-csv", help="Сохранить отчёт в CSV")
    parser.add_argument("--proxy", help="Использовать прокси")
    parser.add_argument("--user-agent", help="User-Agent для HTTP запроса")
    args = parser.parse_args()

    urls = args.urls or DEFAULT_URLS

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        future_to_url = {executor.submit(check_url, url, args): url for url in urls}
        for future in as_completed(future_to_url):
            res = future.result()
            results.append(res)

    # Вывод в консоль
    up, degraded, down = 0, 0, 0
    for r in results:
        if r["status"] == "UP":
            up += 1
        elif r["status"] == "DEGRADED":
            degraded += 1
        else:
            down += 1
        print(f"[{r['status']}] {r['url']:30} dns={r.get('dns_ms','-')}ms tcp={r.get('tcp_ms','-')}ms "
              f"tls={r.get('tls_ms','-')}ms http={r.get('http_ms','-')}ms code={r.get('http_status','-')} "
              f"ssl_days={r.get('ssl_days','-')} notes={','.join(r['notes'])}")

    print(f"Summary: UP={up}, DEGRADED={degraded}, DOWN={down} (total={len(results)})")

    # Сохранение JSON
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)

    # Сохранение CSV
    if args.out_csv:
        keys = sorted({k for r in results for k in r.keys()})
        with open(args.out_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerows(results)

    # Exit code
    if down > 0:
        sys.exit(2)
    elif degraded > 0:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()