#!/usr/bin/env python3
"""URnetwork screening + monitoring, runs in GitHub Actions. (v3)

Modes:
  screen <CC>   enumerate providers for country, test exits, bind cleanest, write results-<CC>.json
  monitor <CC>  test current bound proxy; if failed/dirty, delete and re-screen
  clash         build combined Clash subscription ur-clash.yaml

Env: UR_KEY (urn_ api key, required). Optional: IPINFO_TOKEN (IPinfo API
token), PROXYCHECK_KEY (proxycheck.io free key). Both optional checks
degrade to "unverified" when unset or rate-limited, never to "safe".
Results never contain proxy tokens; the local agent reconstructs
https_proxy_url via the API when building subscriptions.
Criteria (user 2026-12-07): real residential ISP, hosting=false, proxy=false,
exit stable across 3 tests, Ping0 shared 1-10 preferred, Scamalytics fraud
<=10 preferred, no proxy/VPN/Tor/datacenter flags. If nothing fully qualifies,
report the trade-offs instead of lowering the bar silently. A score that
could not be queried counts as unverified, never as safe.

v3 (2026-12-08, iplark review): IPinfo systematically censuses URnetwork
exits (privacy.vpn=true, service="URnetwork", is_anonymous=true), which is
why iplark scored both exits <40 while ip-api/Scamalytics/proxycheck all
passed them. Shortlisted exits now get an IPinfo privacy check; ranking
prefers exits IPinfo has not flagged, then the most lightly flagged
(freshest first_seen), then the v2 signals. Monitor re-checks IPinfo and
re-screens when the bound exit becomes newly flagged.

Fixed 2026-12-07 (run #1 bugs): my-ip-info nests the IP under "info";
proxies are deleted via POST /network/remove-client {client_id} (there is
no /network/delete-proxy endpoint); /network/proxies rows carry credentials
under "proxy_client". Test proxies are always deleted after testing to free
the single free-plan slot; the winner is rebuilt and retested at the end.
"""
import json, os, re, subprocess, sys, time, urllib.request

API = "https://api.bringyour.com"
KEY = os.environ.get("UR_KEY", "")
CREATE_MIN_INTERVAL = 13

COUNTRIES = {
    "PH": {"name": "Philippines", "queries": ["Philippines", "Manila", "Metro Manila", "Concepcion", "Paco"]},
    "JP": {"name": "Japan", "queries": ["Japan", "Tokyo", "Shinjuku", "Shibuya City", "Sapporo", "Inzai", "Chiba"]},
}
DATACENTER_HINTS = ["hosting", "cloud", "datacenter", "data center", "vps", "server", "cdn", "amazon", "google", "microsoft", "azure", "ovh", "hetzner", "digitalocean", "linode", "vultr", "oracle", "alibaba", "tencent",
                    # satellite CGNAT: thousands of customers share one egress IP,
                    # aggregators flag it VPN-like; not a household landline exit
                    "starlink", "space exploration", "satellite",
                    # AS984 operator names (AS type Hosting despite ip-api hosting=false)
                    "ztnet", "octopus"]

# ASNs excluded outright, with evidence:
# AS984 Octopus/Ztnet - IPinfo AS Type "Hosting", Hosting detected (2026-12-07 check);
#   user intel site flagged 195.86.134.2 datacenter/broadcast/active-proxy, score 32.
# AS14593 Starlink - CGNAT, thousands share one public IP, VPN-like aggregation.
EXCLUDE_ASNS = {"AS984", "AS14593"}

# Known consumer broadband ISPs per country: rank bonus (not a hard allowlist,
# unknown ISPs can still win if every score is clean).
PREFERRED_ISP = {
    "PH": ["philippine long distance", "pldt", "globe telecom", "converge", "sky cable", "sky broadband"],
    "JP": ["sony", "softbank", "ntt", "ocn", "kddi", "biglobe", "nifty", "au one", "eo", "commufa"],
}

# An exit IP shared by this many distinct providers is a proxy-farm / NAT pool
# exit, not one household's line (the AS984 winner was shared by dozens).
SHARED_EXIT_REJECT = 4

def post(path, payload, tok=None):
    req = urllib.request.Request(API + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    if tok: req.add_header("Authorization", "Bearer " + tok)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())

def get_json(url, timeout=25):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode())

def curl_via_proxy(proxy_url, url, timeout=60):
    out = subprocess.run(["curl", "-s", "--proxy-insecure", "--max-time", str(timeout), "-x", proxy_url, url],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"curl rc={out.returncode} {out.stderr[:120]}")
    return out.stdout

def locations(query):
    return post("/network/find-provider-locations", {"query": query}).get("locations", [])

def enumerate_providers(cc, max_total=80):
    loc_ids, seen_loc = [], set()
    for q in COUNTRIES[cc]["queries"]:
        for loc in locations(q):
            code = (loc.get("country_code") or "").lower()
            if code and code != cc.lower():
                continue
            lid = loc.get("location_id")
            if lid and lid not in seen_loc:
                seen_loc.add(lid); loc_ids.append(lid)
    seen, provs = set(), []
    for round_ in range(6):
        res = post("/network/find-providers2",
                   {"specs": [{"location_id": lid} for lid in loc_ids],
                    "count": 30, "rank_mode": "quality",
                    "exclude_client_ids": sorted(seen)}, KEY)
        new = 0
        for p in res.get("providers", []):
            cid = p.get("client_id")
            if cid and cid not in seen:
                seen.add(cid); new += 1
                provs.append({"client_id": cid, "location": (p.get("location") or {}).get("city") or (p.get("location") or {}).get("country")})
        print(f"enumerate round {round_+1}: +{new}, total {len(provs)}")
        if new == 0 or len(provs) >= max_total:
            break
    return provs[:max_total]

_last = 0.0
def create_proxy(client_id):
    """Return (proxy_client_dict, proxy_client_id)."""
    global _last
    wait = CREATE_MIN_INTERVAL - (time.time() - _last)
    if wait > 0: time.sleep(wait)
    payload = {"proxy_config": {"initial_device_state": {"location": {"connect_location_id": {"client_id": client_id}}}}}
    res = post("/network/auth-client", payload, KEY)
    _last = time.time()
    if res.get("error"): raise RuntimeError(str(res["error"])[:200])
    pc = res.get("proxy_config_result") or {}
    if not pc.get("https_proxy_url"):
        # fall back to the documented subdomain form
        if pc.get("auth_token") and pc.get("proxy_host") and pc.get("https_proxy_port"):
            pc["https_proxy_url"] = f"https://{pc['auth_token']}.{pc['proxy_host']}:{pc['https_proxy_port']}"
    return pc, res.get("client_id") or pc.get("client_id")

def delete_proxy(proxy_client_id):
    if not proxy_client_id: return
    try:
        res = post("/network/remove-client", {"client_id": proxy_client_id}, KEY)
        if res.get("error"): print("remove-client error", proxy_client_id, str(res["error"])[:120])
    except Exception as e: print("remove-client failed", proxy_client_id, e)

def list_proxies():
    req = urllib.request.Request(API + "/network/proxies", headers={"Authorization": "Bearer " + KEY})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode()).get("clients", [])

def proxy_url_of(row):
    pc = row.get("proxy_client") or {}
    return pc.get("https_proxy_url") or row.get("https_proxy_url") or ""

def proxy_client_id_of(row):
    pc = row.get("proxy_client") or {}
    return row.get("client_id") or pc.get("client_id")

def exit_tests(proxy_url, times=3):
    ips = []
    for _ in range(times):
        ip = ""
        for attempt in range(2):
            try:
                data = json.loads(curl_via_proxy(proxy_url, API + "/my-ip-info"))
                ip = (data.get("info") or {}).get("ip") or data.get("ip") or data.get("address") or ""
                if ip: break
            except Exception:
                ip = ""
            time.sleep(5)
        ips.append(ip)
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
        shared = re.search(r"(?:共享|共用)[^0-9]{0,24}(\d+)", html)
        return {"risk": int(risk.group(1)) if risk else None,
                "shared": int(shared.group(1)) if shared else None,
                "note": "parsed" if (risk or shared) else "unparsed: query failed or blocked, needs manual check"}
    except Exception as e:
        return {"risk": None, "shared": None, "note": f"query failed: {str(e)[:80]}"}

def scamalytics(ip):
    try:
        html = fetch_text(f"https://scamalytics.com/ip/{ip}")
        fraud = re.search(r"Fraud Score[^0-9]{0,40}(\d+)", html)
        low = html.lower()
        def flag(pat):
            m = re.search(pat + r"[^<]{0,120}?(yes|no|true|false)", low)
            return (m.group(1) in ("yes", "true")) if m else None
        flags = {"residential_proxy": flag(r"residential proxy"),
                 "vpn": flag(r"\bvpn\b"), "tor": flag(r"\btor\b"),
                 "datacenter": flag(r"datacenter|data center")}
        return {"fraud": int(fraud.group(1)) if fraud else None, "flags": flags,
                "note": "parsed" if fraud else "unparsed: needs manual check"}
    except Exception as e:
        return {"fraud": None, "flags": {}, "note": f"query failed: {str(e)[:80]}"}

def proxycheck(ip):
    """Second-opinion proxy/VPN/hosting check (proxycheck.io).

    Keyless tier allows ~100 queries/day per source IP, so callers must only
    query a shortlist of distinct exits, never every candidate. A failed or
    unparsed query returns verdict None (unverified), never "safe"."""
    key = os.environ.get("PROXYCHECK_KEY", "")
    url = f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1"
    if key:
        url += f"&key={key}"
    try:
        data = get_json(url, timeout=20)
        row = data.get(ip) or {}
        if data.get("status") != "ok" or not row:
            # "denied" = daily quota exhausted (keyless shared tier): the
            # exit stays unverified, it is not evidence of cleanliness.
            note = ("quota denied: unverified" if data.get("status") == "denied"
                    else f"unparsed: status={data.get('status')}")
            return {"verdict": None, "note": note}
        return {"verdict": row.get("proxy"), "type": row.get("type"),
                "risk": row.get("risk"), "provider": row.get("provider"),
                "note": "parsed"}
    except Exception as e:
        return {"verdict": None, "note": f"query failed: {str(e)[:80]}"}

def proxycheck_dirty(pc):
    """True only on positive evidence of proxy/VPN/hosting/high risk."""
    if not pc or pc.get("verdict") is None:
        return False
    if str(pc.get("verdict")).lower() == "yes":
        return True
    if str(pc.get("type") or "").lower() in ("hosting", "vpn", "tor", "socks", "socks4", "socks5", "compromised server"):
        return True
    try:
        return int(pc.get("risk") or 0) >= 66
    except (TypeError, ValueError):
        return False

def _ipinfo_parse(data):
    """Normalize an IPinfo response into the privacy fields v3 ranks on.

    Returns None when the response carries no privacy block (free-tier
    responses omit it): absence of data is unverified, never clean."""
    if not isinstance(data, dict):
        return None
    # The widget demo endpoint wraps the payload: {"input": ip, "data": {...}}
    if isinstance(data.get("data"), dict) and "privacy" in data["data"]:
        data = data["data"]
    priv = data.get("privacy")
    if not isinstance(priv, dict):
        return None
    def _flag(name):
        v = priv.get(name)
        return v if isinstance(v, bool) else None
    anon = priv.get("is_anonymous")
    if not isinstance(anon, bool):
        anon = data.get("is_anonymous")
    if not isinstance(anon, bool):
        anon = any(_flag(k) for k in ("vpn", "proxy", "tor", "relay"))
    provider = priv.get("provider") if isinstance(priv.get("provider"), dict) else {}
    return {"vpn": _flag("vpn"), "proxy": _flag("proxy"), "tor": _flag("tor"),
            "relay": _flag("relay"), "hosting": _flag("hosting"),
            "service": priv.get("service") or provider.get("vpn_name") or None,
            "is_anonymous": bool(anon),
            "first_seen": priv.get("first_seen") or data.get("first_seen"),
            "last_seen": priv.get("last_seen") or data.get("last_seen")}

def ipinfo_privacy(ip):
    """IPinfo privacy census check (the iplark same-source signal).

    Tries the token API first when IPINFO_TOKEN is set, then IPinfo's
    public widget demo endpoint (the source the 2026-12-08 review used).
    Any failure returns verified=False with a note; callers must treat
    that as unverified, never as safe."""
    attempts = []
    token = os.environ.get("IPINFO_TOKEN", "")
    if token:
        attempts.append(f"https://ipinfo.io/{ip}?token={token}")
    attempts.append(f"https://ipinfo.io/widget/demo/{ip}")
    last_note = "no attempt made"
    for url in attempts:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0",
                                                       "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read().decode())
            parsed = _ipinfo_parse(data)
            if parsed is not None:
                parsed["verified"] = True
                parsed["note"] = "parsed"
                return parsed
            last_note = "unparsed: no privacy block in response"
        except Exception as e:
            last_note = f"query failed: {str(e)[:80]}"
    return {"vpn": None, "proxy": None, "tor": None, "relay": None,
            "hosting": None, "service": None, "is_anonymous": None,
            "first_seen": None, "last_seen": None,
            "verified": False, "note": last_note}

def ipinfo_level(ii):
    """0 = verified unflagged, 1 = unverified, 2 = flagged (anonymous/
    proxy/tor/relay/hosting), 3 = flagged as a named VPN service
    (vpn=true or service set, e.g. URnetwork). Lower ranks first."""
    if not ii or not ii.get("verified"):
        return 1
    if ii.get("vpn") or ii.get("service"):
        return 3
    if ii.get("is_anonymous") or ii.get("proxy") or ii.get("tor") \
            or ii.get("relay") or ii.get("hosting"):
        return 2
    return 0

def _seen_age_days(ii):
    """Days since IPinfo first saw this exit; fresher = less censused.
    Missing/unparseable first_seen sorts last among flagged exits."""
    fs = (ii or {}).get("first_seen")
    if not fs:
        return 9999
    try:
        import datetime
        d = datetime.date.fromisoformat(str(fs)[:10])
        return max(0, (datetime.date.today() - d).days)
    except (ValueError, TypeError):
        return 9999

def ipinfo_flagged(ii):
    return ipinfo_level(ii) >= 2

def score_candidate(cc, ia, p0, sc):
    """Return (hard_ok, fully_verified, rank_tuple, reasons). Lower rank = cleaner.

    hard_ok: residential basics pass. fully_verified: hard_ok plus both score
    sources actually parsed, fraud <=25, no scam flags, not mobile.
    Unparsed scores never count as safe."""
    reasons = []
    if ia.get("status") != "success": return False, False, (9,), ["ip-api failed"]
    if ia.get("countryCode") != cc: reasons.append(f"country {ia.get('countryCode')} != {cc}")
    if ia.get("hosting"): reasons.append("hosting=true")
    if ia.get("proxy"): reasons.append("proxy=true")
    isp = (ia.get("isp") or "") + " " + (ia.get("org") or "") + " " + (ia.get("as") or "")
    if any(h in isp.lower() for h in DATACENTER_HINTS): reasons.append(f"datacenter-ish ISP: {isp[:60]}")
    # ASNs flagged datacenter/broadcast by third-party intel despite
    # ip-api hosting=false (see EXCLUDE_ASNS evidence notes).
    asn = (ia.get("as") or "").split()[0].upper() if ia.get("as") else ""
    if asn in EXCLUDE_ASNS: reasons.append(f"excluded ASN {asn}")
    flags = sc.get("flags") or {}
    if any(flags.get(k) for k in ("residential_proxy", "vpn", "tor", "datacenter")):
        reasons.append("scamalytics flag")
    fraud = sc.get("fraud"); shared = p0.get("shared"); risk = p0.get("risk")
    mobile = bool(ia.get("mobile"))
    if fraud is not None and fraud > 25: reasons.append(f"fraud {fraud} > 25")
    hard_ok = not reasons
    fully = hard_ok and fraud is not None and (shared is not None or risk is not None) and not mobile
    preferred = any(k in isp.lower() for k in PREFERRED_ISP.get(cc, []))
    rank = (0 if fully else 1,
            0 if (fraud is not None and fraud <= 10) else 1,
            0 if (shared is not None and 1 <= shared <= 10) else 1,
            1 if mobile else 0,
            0 if preferred else 1,
            fraud if fraud is not None else 50,
            shared if shared is not None else 50,
            risk if risk is not None else 50)
    return hard_ok, fully, rank, reasons

def apply_shared_exit_rule(results):
    """Reject/penalize exits shared by many providers (farm/NAT-pool signal).

    Mutates candidate records in place: adds exit_provider_count, appends a
    reject reason at >= SHARED_EXIT_REJECT providers, and appends the count
    to the rank tuple so 2-3-provider exits sort behind unique exits."""
    from collections import Counter
    counts = Counter(r["exit_ip"] for r in results if r.get("exit_ip"))
    for r in results:
        ip = r.get("exit_ip")
        if not ip:
            continue
        n = counts[ip]
        r["exit_provider_count"] = n
        if r.get("hard_ok") and n >= SHARED_EXIT_REJECT:
            r["hard_ok"] = False
            r["fully_verified"] = False
            r.setdefault("reasons", []).append(f"exit shared by {n} providers (farm/NAT pool)")
            r["verdict"] = "reject: " + "; ".join(r["reasons"])
        if r.get("rank") is not None:
            r["rank"] = list(r["rank"]) + [n]
    return results

def apply_proxycheck_shortlist(results, limit=12):
    """Proxycheck only the best distinct exits (keyless quota ~100/day).

    Positive dirty evidence rejects the candidate; an unparsed/failed query
    leaves it unverified (recorded, never counted as safe)."""
    cands = sorted([r for r in results if r.get("hard_ok")], key=lambda r: r["rank"])
    seen_exit, shortlist = set(), []
    for r in cands:
        if r["exit_ip"] in seen_exit:
            continue
        seen_exit.add(r["exit_ip"])
        shortlist.append(r)
        if len(shortlist) >= limit:
            break
    by_exit = {}
    for r in shortlist:
        pc = proxycheck(r["exit_ip"])
        by_exit[r["exit_ip"]] = pc
        time.sleep(1)
    for r in results:
        pc = by_exit.get(r.get("exit_ip"))
        if pc is None:
            continue
        r["proxycheck"] = pc
        if r.get("hard_ok") and proxycheck_dirty(pc):
            r["hard_ok"] = False
            r["fully_verified"] = False
            r.setdefault("reasons", []).append(
                f"proxycheck dirty: verdict={pc.get('verdict')} type={pc.get('type')} risk={pc.get('risk')}")
            r["verdict"] = "reject: " + "; ".join(r["reasons"])
        elif r.get("hard_ok") and pc.get("verdict") is not None:
            # verified-clean second opinion breaks ties ahead of unverified
            try:
                r["rank"] = list(r["rank"]) + [int(pc.get("risk") or 0)]
            except (TypeError, ValueError):
                pass
    return results

def apply_ipinfo_shortlist(results, limit=20):
    """IPinfo privacy check on the best distinct hard_ok exits (v3).

    Flagged exits are downgraded, not rejected: IPinfo censuses most
    URnetwork exits, so rejecting every flagged exit could leave no
    candidate at all. final_rank() sorts unflagged first, then the most
    lightly flagged (freshest first_seen). Unverified stays unverified."""
    cands = sorted([r for r in results if r.get("hard_ok")], key=lambda r: r["rank"])
    seen_exit, shortlist = set(), []
    for r in cands:
        if r["exit_ip"] in seen_exit:
            continue
        seen_exit.add(r["exit_ip"])
        shortlist.append(r)
        if len(shortlist) >= limit:
            break
    by_exit = {}
    for r in shortlist:
        by_exit[r["exit_ip"]] = ipinfo_privacy(r["exit_ip"])
        time.sleep(1)
    for r in results:
        ii = by_exit.get(r.get("exit_ip"))
        if ii is None:
            continue
        r["ipinfo"] = ii
        r["ipinfo_level"] = ipinfo_level(ii)
    return results

def final_rank(r):
    """v3 ordering: IPinfo unflagged > lightly flagged (fresh first) >
    v2 signals (fully verified, fraud, shared, mobile, preferred ISP,
    provider count, proxycheck risk/type). Lower sorts first."""
    ii = r.get("ipinfo")
    level = ipinfo_level(ii)
    age = _seen_age_days(ii) if level >= 2 else 0
    base = list(r.get("rank") or [9])
    # base layout from score_candidate + shared rule + proxycheck append:
    # [fully, fraud<=10, shared1-10, mobile, preferred, fraud, shared,
    #  ping0risk, provider_count?, proxycheck_risk?]
    def at(i, default):
        return base[i] if i < len(base) else default
    pc = r.get("proxycheck") or {}
    try:
        pc_risk = int(pc.get("risk")) if pc.get("risk") is not None else 999
    except (TypeError, ValueError):
        pc_risk = 999
    # proxycheck "Business" type on a supposed household exit is a weak
    # negative signal (JP winner in run #6): rank it behind Residential.
    pc_business = 1 if str(pc.get("type") or "").lower() == "business" else 0
    return (level, age,
            at(0, 1), at(1, 1), at(2, 1), at(3, 0), at(4, 1),
            at(5, 50), at(6, 50), at(7, 50),
            r.get("exit_provider_count") or at(8, 1),
            pc_business, pc_risk)

def speed_test(proxy_url):
    t0 = time.time()
    try:
        out = subprocess.run(["curl", "-s", "--proxy-insecure", "--max-time", "30", "-x", proxy_url,
                              "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{time_total}",
                              "https://speed.cloudflare.com/__down?bytes=1000000"],
                             capture_output=True, text=True)
        return {"result": out.stdout.strip(), "wall_s": round(time.time() - t0, 2)}
    except Exception as e:
        return {"error": str(e)[:120]}

def test_provider(cc, p):
    rec = {"client_id": p["client_id"], "location": p.get("location")}
    pc_id = None
    try:
        pc, pc_id = create_proxy(p["client_id"])
        rec["proxy_id"] = pc.get("proxy_id")
        url = pc.get("https_proxy_url", "")
        if not url:
            rec["verdict"] = "reject: no https_proxy_url"
            return rec
        time.sleep(3)
        ips = exit_tests(url, 3)
        rec["exit_ips"] = ips
        uniq = sorted(set(i for i in ips if i))
        if len(uniq) != 1:
            rec["verdict"] = "reject: exit unstable/timeout"
            return rec
        ip = uniq[0]; rec["exit_ip"] = ip
        ia = ip_api(ip); rec["ip_api"] = ia
        p0 = ping0(ip); sc = scamalytics(ip)
        rec["ping0"] = p0; rec["scamalytics"] = sc
        hard_ok, fully, rank, reasons = score_candidate(cc, ia, p0, sc)
        rec["hard_ok"] = hard_ok; rec["fully_verified"] = fully
        rec["rank"] = list(rank); rec["reasons"] = reasons
        rec["verdict"] = "candidate" if hard_ok else "reject: " + "; ".join(reasons or ["fraud>25"])
        return rec
    except Exception as e:
        rec["verdict"] = f"reject: {str(e)[:160]}"
        return rec
    finally:
        # always free the single free-plan slot; winner is rebuilt later
        delete_proxy(pc_id)

def bind_winner(cc, cand):
    """Rebuild the winning proxy and retest. Returns (status, winner_rec)."""
    pc, pc_id = create_proxy(cand["client_id"])
    url = pc.get("https_proxy_url", "")
    rec = dict(cand)
    rec["proxy_id"] = pc.get("proxy_id")
    rec["proxy_client_id"] = pc_id
    if not url:
        delete_proxy(pc_id)
        return "bound_but_retest_failed", rec
    time.sleep(3)
    rec["retest_immediate"] = exit_tests(url, 3)
    uniq = sorted(set(i for i in rec["retest_immediate"] if i))
    if len(uniq) != 1:
        delete_proxy(pc_id)
        return "bound_but_retest_failed", rec
    rec["exit_ip"] = uniq[0]
    ia = ip_api(uniq[0]); rec["ip_api"] = ia
    p0 = ping0(uniq[0]); sc = scamalytics(uniq[0])
    rec["ping0"] = p0; rec["scamalytics"] = sc
    hard_ok, fully, rank, reasons = score_candidate(cc, ia, p0, sc)
    pc2 = proxycheck(uniq[0])
    rec["proxycheck"] = pc2
    if hard_ok and proxycheck_dirty(pc2):
        hard_ok = False
        reasons = reasons + [f"proxycheck dirty on bind: verdict={pc2.get('verdict')} type={pc2.get('type')} risk={pc2.get('risk')}"]
    ii2 = ipinfo_privacy(uniq[0])
    rec["ipinfo"] = ii2
    rec["ipinfo_level"] = ipinfo_level(ii2)
    if hard_ok and ipinfo_flagged(ii2) and ipinfo_level(cand.get("ipinfo")) == 0 \
            and uniq[0] != cand.get("exit_ip"):
        # The rebuild landed on a different, IPinfo-flagged exit while the
        # tested exit was verified unflagged: fail this bind so screen()
        # tries the next candidate instead of settling for a flagged exit.
        hard_ok = False
        reasons = reasons + [f"ipinfo flagged on bind: service={ii2.get('service')} vpn={ii2.get('vpn')} exit changed from tested {cand.get('exit_ip')}"]
    # Fully verified in v3 also requires a verified-unflagged IPinfo result;
    # flagged or unverified binds report bound_unverified_scores with the
    # ipinfo state recorded above (never silently "safe").
    fully = fully and rec["ipinfo_level"] == 0
    rec["hard_ok"] = hard_ok; rec["fully_verified"] = fully; rec["reasons"] = reasons
    rec["rank"] = list(final_rank(rec))
    if not hard_ok:
        delete_proxy(pc_id)
        return "bound_but_retest_failed", rec
    print("waiting 600s for retest...")
    time.sleep(600)
    rec["retest_10min"] = exit_tests(url, 3)
    uniq2 = sorted(set(i for i in rec["retest_10min"] if i))
    rec["speed"] = speed_test(url)
    if uniq2 != [uniq[0]]:
        delete_proxy(pc_id)
        return "bound_but_retest_failed", rec
    return ("bound" if fully else "bound_unverified_scores"), rec

def screen(cc):
    # clear leftovers from earlier runs so the free slot is free
    for row in list_proxies():
        print("clearing pre-existing proxy", proxy_client_id_of(row))
        delete_proxy(proxy_client_id_of(row))
    provs = enumerate_providers(cc)
    print(f"{cc}: {len(provs)} providers")
    results = []
    for p in provs:
        rec = test_provider(cc, p)
        print(json.dumps(rec, ensure_ascii=False)[:300])
        results.append(rec)
    results = apply_shared_exit_rule(results)
    results = apply_proxycheck_shortlist(results)
    results = apply_ipinfo_shortlist(results)
    for r in results:
        if r.get("hard_ok"):
            r["rank"] = list(final_rank(r))
    final = {"country": cc, "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "providers_tested": len(results), "candidates": results}
    cands = sorted([r for r in results if r.get("hard_ok")], key=lambda r: r["rank"])
    final["status"] = "no_qualified_candidate"
    for cand in cands[:3]:
        status, winner = bind_winner(cc, cand)
        winner.pop("proxy_client_id", None)
        final["winner"] = winner
        final["status"] = status
        if status in ("bound", "bound_unverified_scores"):
            break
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
    url = proxy_url_of(p)
    pc_id = proxy_client_id_of(p)
    if not url:
        status["status"] = "no_url_rescreen"; print(json.dumps(status))
        delete_proxy(pc_id); screen(cc); return
    ips = exit_tests(url, 3)
    uniq = sorted(set(i for i in ips if i))
    ok = len(uniq) == 1
    detail = {"exit_ips": ips}
    if ok:
        ia = ip_api(uniq[0]); detail["ip_api"] = ia
        ok = ia.get("countryCode") == cc and not ia.get("hosting") and not ia.get("proxy")
        _asn = (ia.get("as") or "").split()[0].upper() if ia.get("as") else ""
        _org = ((ia.get("isp") or "") + " " + (ia.get("org") or "") + " " + (ia.get("as") or "")).lower()
        if _asn in EXCLUDE_ASNS or any(k in _org for k in DATACENTER_HINTS):
            ok = False
    if ok:
        sc = scamalytics(uniq[0]); detail["scamalytics"] = sc
        flags = sc.get("flags") or {}
        if (sc.get("fraud") is not None and sc["fraud"] > 25) or any(flags.get(k) for k in ("residential_proxy", "vpn", "tor", "datacenter")):
            ok = False; detail["dirty"] = True
    if ok:
        pc = proxycheck(uniq[0]); detail["proxycheck"] = pc
        if proxycheck_dirty(pc):
            ok = False; detail["dirty"] = True
    if ok:
        ii = ipinfo_privacy(uniq[0]); detail["ipinfo"] = ii
        detail["ipinfo_level"] = ipinfo_level(ii)
        if ipinfo_flagged(ii):
            # Re-screen only when the exit is newly flagged (or worse than
            # last recorded): an exit bound while already flagged (all
            # candidates flagged, lightest chosen) must not churn every
            # monitor cycle. No prior record counts as newly flagged, so
            # the first v3 monitor after deploy refreshes stale exits.
            prior_level = None
            try:
                with open(f"results-{cc}.json") as f:
                    prior = json.load(f)
                prior_ii = prior.get("ipinfo") or (prior.get("winner") or {}).get("ipinfo")
                if prior_ii is not None:
                    prior_level = ipinfo_level(prior_ii)
                elif prior.get("ipinfo_level") is not None:
                    prior_level = prior["ipinfo_level"]
            except Exception:
                prior_level = None
            detail["ipinfo_prior_level"] = prior_level
            if prior_level is None or detail["ipinfo_level"] > prior_level:
                ok = False; detail["dirty"] = True
                detail["ipinfo_newly_flagged"] = True
    status.update(detail)
    if ok:
        status["status"] = "healthy"; status["exit_ip"] = uniq[0]
        with open(f"results-{cc}.json", "w") as f: json.dump(status, f, ensure_ascii=False, indent=1)
        print(json.dumps(status)[:400])
    else:
        status["status"] = "failed_rescreen"; print(json.dumps(status)[:400])
        delete_proxy(pc_id)
        screen(cc)

def clash():
    """Build combined Clash subscription (all countries in one file)."""
    labels = {"PH": "UR-PH", "JP": "UR-JP"}
    nodes = []
    for cc in ("PH", "JP"):
        key = os.environ.get(f"UR_KEY_{cc}")
        if not key:
            continue
        req = urllib.request.Request(API + "/network/proxies", headers={"Authorization": "Bearer " + key})
        with urllib.request.urlopen(req, timeout=30) as r:
            clients = json.loads(r.read().decode()).get("clients", [])
        for c in clients:
            pc = c.get("proxy_client") or {}
            host, port, token = pc.get("proxy_host"), pc.get("https_proxy_port"), pc.get("auth_token")
            if host and port:
                nodes.append((labels[cc], host, port, token or ""))
    lines = ["proxies:"]
    for label, host, port, token in nodes:
        # UR edges route by the token subdomain (https_proxy_url form:
        # https://<token>.<edge-host>:<port>); bare-host Basic auth is
        # rejected by the edge, so use the subdomain form with no userinfo.
        server = f"{token}.{host}" if token else host
        lines.append(f'  - name: "{label}"')
        lines.append("    type: http")
        lines.append(f"    server: {server}")
        lines.append(f"    port: {port}")
        lines.append("    tls: true")
    lines.append("")
    lines.append("proxy-groups:")
    lines.append('  - name: "UR-住宅"')
    lines.append("    type: select")
    lines.append("    proxies:")
    for label, _, _, _ in nodes:
        lines.append(f'      - "{label}"')
    lines.append("")
    lines.append("rules:")
    lines.append("  - MATCH,UR-住宅")
    with open("ur-clash.yaml", "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"ur-clash.yaml nodes: {len(nodes)}")

if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "clash":
        clash()
    else:
        cc = sys.argv[2].upper()
        (screen if mode == "screen" else monitor)(cc)
