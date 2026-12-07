#!/usr/bin/env python3
"""URnetwork screening + monitoring, runs in GitHub Actions.

Modes:
  screen <CC>   enumerate providers for country, test exits, bind cleanest, write results-<CC>.json
  monitor <CC>  test current bound proxy; if failed/dirty, delete and re-screen

Env: UR_KEY (urn_ api key). Results never contain proxy tokens; the local
agent reconstructs https_proxy_url via the API when building subscriptions.
Criteria (user 2026-12-07): real residential ISP, hosting=false, proxy=false,
exit stable across 3 tests, Ping0 shared 1-10 preferred, Scamalytics fraud
<=10 preferred, no proxy/VPN/Tor/datacenter flags. If nothing fully qualifies,
report the trade-offs instead of lowering the bar silently.
"""
import json, os, re, subprocess, sys, time, urllib.request

API = "https://api.bringyour.com"
KEY = os.environ["UR_KEY"]
CREATE_MIN_INTERVAL = 13

COUNTRIES = {
    "PH": {"name": "Philippines", "queries": ["Philippines", "Manila", "Metro Manila", "Concepcion", "Paco"]},
    "JP": {"name": "Japan", "queries": ["Japan", "Tokyo", "Shinjuku", "Shibuya City", "Sapporo", "Inzai", "Chiba"]},
}
DATACENTER_HINTS = ["hosting", "cloud", "datacenter", "data center", "vps", "server", "cdn", "amazon", "google", "microsoft", "azure", "ovh", "hetzner", "digitalocean", "linode", "vultr", "oracle", "alibaba", "tencent"]

def post(path, payload, tok=None):
    req = urllib.request.Request(API + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    if tok: req.add_header("Authorization", "Bearer " + tok)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())

def get_json(url, timeout=25):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode())

def curl_via_proxy(proxy_url, url, timeout=25):
    out = subprocess.run(["curl", "-s", "--max-time", str(timeout), "-x", proxy_url, url],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"curl rc={out.returncode} {out.stderr[:120]}")
    return out.stdout

def locations(query):
    return post("/network/find-provider-locations", {"query": query}).get("locations", [])

def enumerate_providers(cc):
    seen, provs = {}, []
    for q in COUNTRIES[cc]["queries"]:
        for loc in locations(q):
            if loc.get("country_code") not in (cc, None) and loc.get("country_code") != cc:
                pass
            res = post("/network/find-providers2",
                       {"specs": [{"location_id": loc["location_id"]}], "count": 30}, KEY)
            for p in res.get("providers", []):
                cid = p.get("client_id")
                if cid and cid not in seen:
                    seen[cid] = True
                    provs.append({"client_id": cid, "location": loc.get("name")})
    return provs

_last = 0.0
def create_proxy(client_id):
    global _last
    wait = CREATE_MIN_INTERVAL - (time.time() - _last)
    if wait > 0: time.sleep(wait)
    payload = {"proxy_config": {"initial_device_state": {"location": {"connect_location_id": {"client_id": client_id}}}}}
    res = post("/network/auth-client", payload, KEY)
    _last = time.time()
    if res.get("error"): raise RuntimeError(str(res["error"])[:160])
    return res.get("proxy_config_result", {})

def delete_proxy(proxy_id):
    try: post("/network/delete-proxy", {"proxy_id": proxy_id}, KEY)
    except Exception as e: print("delete failed", proxy_id, e)

def list_proxies():
    req = urllib.request.Request(API + "/network/proxies", headers={"Authorization": "Bearer " + KEY})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode()).get("clients", [])

def exit_tests(proxy_url, times=3):
    ips = []
    for _ in range(times):
        try:
            info = json.loads(curl_via_proxy(proxy_url, API + "/my-ip-info"))
            ips.append(info.get("ip") or info.get("address") or "")
        except Exception:
            ips.append("")
        time.sleep(2)
    return ips

def ip_api(ip):
    try: return get_json(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,as,org,hosting,proxy,mobile")
    except Exception as e: return {"status": "fail", "error": str(e)[:120]}

def fetch_text(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode(errors="ignore")

def ping0(ip):
    try:
        html = fetch_text(f"https://ping0.cc/ip/{ip}")
        risk = re.search(r"风控[^0-9]{0,24}(\d+)", html)
        shared = re.search(r"共享[^0-9]{0,24}(\d+)", html)
        return {"risk": int(risk.group(1)) if risk else None,
                "shared": int(shared.group(1)) if shared else None,
                "note": "parsed" if (risk or shared) else "unparsed"}
    except Exception as e:
        return {"risk": None, "shared": None, "note": f"query failed: {str(e)[:80]}"}

def scamalytics(ip):
    try:
        html = fetch_text(f"https://scamalytics.com/ip/{ip}")
        fraud = re.search(r"Fraud Score[^0-9]{0,40}(\d+)", html)
        low = html.lower()
        def flag(pat): return bool(re.search(pat, low))
        return {"fraud": int(fraud.group(1)) if fraud else None,
                "residential_proxy": flag(r"residential proxy[^<]{0,40}(yes|true|detected)"),
                "vpn": flag(r"\bvpn\b[^<]{0,40}(yes|true|detected)"),
                "tor": flag(r"\btor\b[^<]{0,40}(yes|true|detected)"),
                "datacenter": flag(r"(datacenter|data center)[^<]{0,40}(yes|true|detected)"),
                "note": "parsed" if fraud else "unparsed"}
    except Exception as e:
        return {"fraud": None, "note": f"query failed: {str(e)[:80]}"}

def score_candidate(cc, ia, p0, sc):
    """Return (qualified, rank_tuple, reasons). Lower rank = cleaner."""
    reasons = []
    if ia.get("status") != "success": return False, (9,), ["ip-api failed"]
    if ia.get("countryCode") != cc: reasons.append(f"country {ia.get('countryCode')} != {cc}")
    if ia.get("hosting"): reasons.append("hosting=true")
    if ia.get("proxy"): reasons.append("proxy=true")
    isp = (ia.get("isp") or "") + " " + (ia.get("org") or "") + " " + (ia.get("as") or "")
    if any(h in isp.lower() for h in DATACENTER_HINTS): reasons.append(f"datacenter-ish ISP: {isp[:60]}")
    if sc.get("residential_proxy") or sc.get("vpn") or sc.get("tor") or sc.get("datacenter"):
        reasons.append("scamalytics flag")
    fraud = sc.get("fraud"); shared = p0.get("shared"); risk = p0.get("risk")
    mobile = bool(ia.get("mobile"))
    qualified = not reasons and (fraud is None or fraud <= 25)
    rank = (0 if (fraud is not None and fraud <= 10) else 1,
            0 if (shared is not None and 1 <= shared <= 10) else 1,
            1 if mobile else 0,
            fraud if fraud is not None else 50,
            shared if shared is not None else 50,
            risk if risk is not None else 50)
    return qualified, rank, reasons

def speed_test(proxy_url):
    t0 = time.time()
    try:
        out = subprocess.run(["curl", "-s", "--max-time", "30", "-x", proxy_url,
                              "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{time_total}",
                              "https://speed.cloudflare.com/__down?bytes=1000000"],
                             capture_output=True, text=True)
        return {"result": out.stdout.strip(), "wall_s": round(time.time() - t0, 2)}
    except Exception as e:
        return {"error": str(e)[:120]}

def screen(cc):
    provs = enumerate_providers(cc)
    print(f"{cc}: {len(provs)} providers")
    results, kept = [], None
    for p in provs:
        rec = {"client_id": p["client_id"], "location": p["location"]}
        try:
            created = create_proxy(p["client_id"])
            rec["proxy_id"] = created.get("proxy_id") or created.get("id")
            url = created.get("https_proxy_url", "")
            if not url:
                rec["verdict"] = "reject: no https_proxy_url"
            else:
                ips = exit_tests(url, 3)
                rec["exit_ips"] = ips
                uniq = sorted(set(i for i in ips if i))
                if len(uniq) != 1:
                    rec["verdict"] = "reject: exit unstable/timeout"
                else:
                    ip = uniq[0]; rec["exit_ip"] = ip
                    ia = ip_api(ip); rec["ip_api"] = ia
                    p0 = ping0(ip); sc = scamalytics(ip)
                    rec["ping0"] = p0; rec["scamalytics"] = sc
                    qualified, rank, reasons = score_candidate(cc, ia, p0, sc)
                    rec["qualified"] = qualified; rec["rank"] = list(rank); rec["reasons"] = reasons
                    rec["verdict"] = "candidate" if qualified else "reject: " + "; ".join(reasons or ["fraud>25"])
                    if qualified:
                        rec["_url"] = url
                        if kept is None or rank < kept[0]:
                            if kept: delete_proxy(kept[1]["proxy_id"])
                            kept = (rank, rec)
                        else:
                            delete_proxy(rec["proxy_id"]); rec.pop("_url", None)
                    else:
                        delete_proxy(rec["proxy_id"])
        except Exception as e:
            rec["verdict"] = f"reject: {str(e)[:140]}"
        print(json.dumps({k: v for k, v in rec.items() if k != "_url"}, ensure_ascii=False)[:300])
        results.append(rec)
    final = {"country": cc, "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "providers_tested": len(results), "candidates": results}
    if kept:
        rank, rec = kept
        url = rec.pop("_url")
        rec["retest_immediate"] = exit_tests(url, 3)
        print("waiting 600s for retest...")
        time.sleep(600)
        rec["retest_10min"] = exit_tests(url, 3)
        rec["speed"] = speed_test(url)
        rec["https_ok"] = bool(rec["retest_10min"] and all(rec["retest_10min"]))
        final["winner"] = {k: v for k, v in rec.items()}
        final["status"] = "bound" if rec["https_ok"] else "bound_but_retest_failed"
    else:
        final["status"] = "no_qualified_candidate"
    with open(f"results-{cc}.json", "w") as f:
        json.dump(final, f, ensure_ascii=False, indent=1)
    print("status:", final["status"])

def monitor(cc):
    proxies = list_proxies()
    status = {"country": cc, "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if not proxies:
        status["status"] = "no_proxy_rescreen"
        print(json.dumps(status)); screen(cc); return
    p = proxies[0]
    cfg = p.get("proxy_config_result") or p.get("proxy_config") or {}
    url = cfg.get("https_proxy_url") or p.get("https_proxy_url") or ""
    pid = p.get("proxy_id") or p.get("id") or cfg.get("proxy_id")
    if not url:
        status["status"] = "no_url_rescreen"; print(json.dumps(status))
        if pid: delete_proxy(pid)
        screen(cc); return
    ips = exit_tests(url, 3)
    uniq = sorted(set(i for i in ips if i))
    ok = len(uniq) == 1
    detail = {"exit_ips": ips}
    if ok:
        ia = ip_api(uniq[0]); detail["ip_api"] = ia
        ok = ia.get("countryCode") == cc and not ia.get("hosting") and not ia.get("proxy")
    status.update(detail)
    if ok:
        status["status"] = "healthy"; status["exit_ip"] = uniq[0]
        with open(f"results-{cc}.json", "w") as f: json.dump(status, f, ensure_ascii=False, indent=1)
        print(json.dumps(status)[:400])
    else:
        status["status"] = "failed_rescreen"; print(json.dumps(status)[:400])
        if pid: delete_proxy(pid)
        screen(cc)

if __name__ == "__main__":
    mode, cc = sys.argv[1], sys.argv[2].upper()
    (screen if mode == "screen" else monitor)(cc)
