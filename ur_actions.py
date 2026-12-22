#!/usr/bin/env python3
"""URnetwork screening + monitoring, runs in GitHub Actions. (v3.8)

v3.8 (2026-12-15, US interim credential-churn gate): v3.6/v3.7 sent
every interim-qualified US exit (level 0 + fraud<=20, e.g. fraud 17)
into search_upgrade on every 6-hourly monitor run; screen() deleted
the bound proxy and rebound it (often the same provider), changing
the proxy credentials and forcing a subscription refresh every
6 hours even though the exit was healthy. Now an interim-qualified
bound exit is healthy and its proxy/credentials are left untouched;
the strict-upgrade screen runs at most once per
UPGRADE_SEARCH_MIN_INTERVAL_S (24h), gated on the results file's
last_upgrade_search_at (stamped by screen()/bind_provider() and
preserved through healthy monitor writes; pre-v3.8 results seed the
gate from checked_at, the last screen/bind write, so deploying v3.8
does not itself churn). Missing/unparseable/far-future timestamps
count as due exactly once: that screen stamps the field and the
gate then holds, so there is no infinite churn (repeated churn
would require the stamped results file to keep being lost, the same
precondition as v3.7 churn). Below-interim, dirty or dead exits
still rescreen immediately, strict-qualified exits stay healthy,
JP/PH behavior is unchanged. Trade-off: a strict exit appearing in
the pool is found at most ~24h later than under v3.7 (plus up to
one 6h monitor interval).

v3.7 (2026-12-11, US bind mode + tested persistence): round 3
(run 2026-12-11 09:42) tested 270/800 and still missed the round-2
interim target provider (Comcast 73.34.25.91): the monitor rescreen
had overwritten results-US.json, so _prior_interim_target found no
client_id and enumeration never reached the provider. Fixes: a new
bind mode (bind <CC> <client_id>) tests and binds one named provider
directly (interim tier for US), falling back to a full screen when
the provider is gone or no longer qualifies; tested providers are
persisted to tested-<CC>.json and US enumeration skips providers
already measured as IPinfo level-3 farms (or datacenter quick
rejects) within TESTED_SKIP_DAYS, so rounds stop re-testing the
same farm batch. Monitor three-state logic unchanged from v3.6.

v3.6 (2026-12-11, US interim tier): user approved binding the best

v3.6 (2026-12-11, US interim tier): user approved binding the best
near-miss while the strict hunt continues ("tallest of the short").
US gains an interim tier: IPinfo level 0 + fraud<=20 + blacklists
clean + US residential carrier body may bind when no strict
(fraud<=10) candidate exists. Binding priority is strict > interim
(interim ordered by fraud, then rank; the previous round's closest
#1 provider — Comcast exit 73.34.25.91, level 0 / fraud 17 — is
tested and bound first when still interim-qualified). results
record bound_tier (strict/interim) and the interim criteria.
Monitor US is three-state: strict-qualified -> healthy; interim-
qualified -> keep searching (screen runs, strict replaces interim
when found, otherwise the interim exit is rebound/restored);
below interim -> re-screen. Strict criteria unchanged; JP/PH
behavior unchanged.

v3.5 (2026-12-11, US round-2 deep screen): round 1 (run #23) tested
200 providers but they all came from a single location (the first
location_id filled the 200 ceiling) and the closest exits were all
IPinfo level 3 on Business/resale ISPs. Fixes: US enumeration is now
multi-location dispersed sampling (round-robin pages across every
location_id, ceiling US_ENUM_MAX=800, providers interleaved by
location so early test batches are geographically diverse); a US
ip-api prescreen (carrier-body ISP only; mobile and Business lines
rejected before any deep intel is spent) runs before the full test,
so IPinfo/Scamalytics/proxycheck quota goes only to exits that can
actually strict-qualify (deep-check totals stay <=60 proxycheck);
US residential-hostname hints join the JP tiebreak (token-matched,
no substring false positives); "Business" ISP lines no longer count
as residential carrier bodies; screen() enforces a wall-clock test
budget and checkpoints results-<CC>.json after every batch, so a
90-minute workflow timeout cannot lose a partial round. Strict
criteria unchanged (level 0 + fraud<=10 + blacklists clean + US
residential carrier body, no filler).

v3.4 (2026-12-10, US strict screening; JP retired): account 2
(liwudi2) moves from JP to US. The v3.2 JP "pin only a pristine
exit" strict rules are parameterized by country (STRICT_COUNTRIES)
and now drive US: bind only if IPinfo level 0 (verified unflagged)
AND Scamalytics fraud <=10 AND blacklists clean (no Scamalytics
flag, proxycheck verified not-dirty) AND the ISP is a US consumer
broadband carrier body (PREFERRED_ISP["US"]; mobile carriers do
not count as residential bodies). US enumeration reuses the JP
per-location pagination (ceiling US_ENUM_MAX=200; the US pool is
deep, so screening stops early once 3 distinct strictly-qualified
exits are in hand instead of walking the whole pool). US shortlist
intel limits are raised (IPINFO_LIMIT_US / PROXYCHECK_LIMIT_US)
within the proxycheck free quota. No qualified US candidate ->
no_strict_us_candidate with closest gaps, previous binding
restored. Monitor re-verifies strict criteria for strict
countries and re-screens when the bound exit newly fails them.
clash() emits UR-PH + UR-US. JP stays defined for compat but no
workflow invokes it anymore.

Modes:
  bind <CC> <client_id>  test+bind one named provider (US interim tier), fall back to screen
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

v3.2 (2026-12-08, JP pin): JP-only changes, PH behavior unchanged.
JP provider enumeration now paginates find-providers2 per location_id
(count=200, exclude_client_ids pages until empty or JP_ENUM_MAX), because
the combined-specs enumeration only surfaced 4 JP providers while the pool
is ~10-16. JP candidates get a residential-hostname tiebreak bonus. JP
binding is strict ("pin only a pristine exit"): a JP candidate may be
bound only if IPinfo level 0 (verified unflagged) AND Scamalytics fraud
<=10 AND blacklists clean (no Scamalytics flag, proxycheck verified
not-dirty) AND the ISP is the residential carrier itself (preferred-ISP
match on top of all v3 hard rules). If no JP candidate meets all four,
screen reports no_strict_jp_candidate with the closest trade-offs and
re-binds the previous provider instead of settling for a flagged exit.
JP tests the full enumerated pool (no early stop; the pool is small).

v3.3 (2026-12-08, lock preservation): monitor preserves the screen winner record; JP screen identifies the locked provider from results or the live proxy and aborts before clearing if it cannot; probe mode enumerates without touching the bound proxy. v3.1 (2026-12-08, speed): same v3 rules and output format, faster wall
clock. Providers are tested in parallel batches (proxy creation stays
rate-limited to the free-plan 5/min cap, live test proxies are bounded
by a slot semaphore); each provider gets a 1-reading quick filter
(ip-api country/hosting/proxy/ASN checks) before the full 3-reading
test; screening stops early once 3 distinct IPinfo level-0 exits are
in hand; the post-bind retest wait drops from 600s to 180s (the
6-hourly monitor re-verifies). The workflow runs PH and JP as
parallel matrix jobs and publishes once from a summary job.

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
import json, os, re, subprocess, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

API = "https://api.bringyour.com"
KEY = os.environ.get("UR_KEY", "")
# Free plan: at most 5 new proxies per minute. 13s spacing keeps a safety
# margin under the cap; this is the hard floor on screening speed
# (80 providers -> ~17 min of creation time no matter the parallelism).
CREATE_MIN_INTERVAL = 13
# Concurrent provider tests (live test proxies). UR_MAX_PARALLEL=1 falls
# back to fully sequential testing if the API ever rejects concurrency.
MAX_PARALLEL = max(1, int(os.environ.get("UR_MAX_PARALLEL", "4")))
BATCH_SIZE = 10            # providers per batch (early-stop granularity)
EARLY_STOP_LEVEL0 = 3      # stop once this many distinct level-0 exits found
RETEST_WAIT_S = 180        # post-bind retest wait (v3: 600)
PROXYCHECK_LIMIT = 12      # distinct exits per run (keyless quota)
IPINFO_LIMIT = 20          # distinct exits per run
JP_ENUM_PAGE = 200         # find-providers2 page size for JP pagination
JP_ENUM_MAX = 200          # JP enumeration ceiling (pool is ~10-16)
JP_STRICT_FRAUD_MAX = 10   # JP pin target: Scamalytics fraud ceiling
# v3.4 US strict screening (JP rules parameterized by country):
# v3.5: dispersed multi-location sampling raises the ceiling to 800;
# the wall-clock budget below (not the ceiling) bounds a single run.
US_ENUM_MAX = 800          # US enumeration ceiling (dispersed sampling)
US_ENUM_PER_ROUND = 25     # providers per location per sampling round
STRICT_FRAUD_MAX = 10      # strict pin target: Scamalytics fraud ceiling
STRICT_COUNTRIES = {"US", "JP"}   # countries bound only to pristine exits
INTERIM_COUNTRIES = {"US"}        # v3.6: may bind a near-miss tier
INTERIM_FRAUD_MAX = 20            # interim ceiling (user 2026-12-11)
INTERIM_TARGET_EXIT = "73.34.25.91"  # round-2 closest #1 (Comcast)
UPGRADE_SEARCH_MIN_INTERVAL_S = 24 * 3600  # v3.8: strict-upgrade screen at most daily while interim-healthy
UPGRADE_SEARCH_CLOCK_SKEW_S = 3600         # v3.8: timestamps further in the future than this are invalid
STRICT_EARLY_STOP = 3      # strict screen stops once this many qualified exits found
IPINFO_LIMIT_US = 60       # US shortlist IPinfo checks per run
PROXYCHECK_LIMIT_US = 50   # US shortlist proxycheck checks per run (deep-check total <=60; free quota ~100/day)
# v3.5 wall-clock budgets (workflow timeout is 90 min): stop testing
# new providers after TEST_BUDGET, stop starting new bind attempts
# after BIND_DEADLINE, always leaving room to write final results.
SCREEN_TEST_BUDGET_S = int(os.environ.get("UR_SCREEN_TEST_BUDGET_S", str(70 * 60)))
SCREEN_BIND_DEADLINE_S = int(os.environ.get("UR_SCREEN_BIND_DEADLINE_S", str(83 * 60)))
TESTED_SKIP_DAYS = 7       # v3.7: skip known farm providers measured within this window
TESTED_SKIP_COUNTRIES = {"US"}  # JP pool is tiny; never skip there
ENUM_MAX = {"JP": JP_ENUM_MAX, "US": US_ENUM_MAX}  # per-location paginated enumeration

COUNTRIES = {
    "PH": {"name": "Philippines", "queries": ["Philippines", "Manila", "Metro Manila", "Concepcion", "Paco"]},
    "JP": {"name": "Japan", "queries": ["Japan", "Tokyo", "Shinjuku", "Shibuya City", "Sapporo", "Inzai", "Chiba"]},
    "US": {"name": "United States", "queries": ["United States", "New York", "Los Angeles", "Chicago", "Houston", "Dallas", "Seattle", "San Francisco", "Atlanta", "Miami", "Denver", "Phoenix", "Boston", "Washington", "Philadelphia", "Minneapolis", "Detroit", "Portland", "Las Vegas", "Charlotte", "Nashville", "Austin", "Columbus", "Pittsburgh", "Sacramento", "Kansas City", "Salt Lake City", "San Diego", "Tampa", "Orlando", "Baltimore", "Milwaukee", "Albuquerque", "Tucson", "Raleigh", "Oakland"]},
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
    # v3.4: US consumer broadband carrier bodies (fixed-line residential).
    # Mobile carriers are excluded separately (MOBILE_CARRIER_HINTS +
    # ip-api mobile=true); Starlink stays hard-excluded via EXCLUDE_ASNS.
    "US": ["comcast", "xfinity", "charter", "spectrum", "at&t", "verizon",
           "cox", "lumen", "centurylink", "frontier", "altice", "optimum",
           "mediacom", "google fiber", "astound", "rcn", "wideopenwest",
           "windstream", "consolidated communications", "earthlink",
           "sparklight", "cable one", "atlantic broadband", "breezeline",
           "armstrong", "midco", "shentel", "tds telecom", "ziply",
           "epb", "metronet"],
}

# Mobile-carrier name hints: a mobile exit is not a household landline
# body even when the brand also sells fixed broadband (AT&T Mobility,
# Verizon Wireless). ip-api mobile=true is the primary signal; these
# name hints catch rows where mobile is missing/false.
MOBILE_CARRIER_HINTS = ["t-mobile", "verizon wireless", "at&t mobility",
                        "sprint", "cricket", "metro by t-mobile",
                        "boost mobile", "us cellular", "cellular",
                        "wireless", "mobile"]

# v3.5: Business/enterprise lines of a carrier brand are not household
# residential bodies (round-1 closest exits sat on Verizon Business).
# A carrier-name match with a business hint does not count as the
# residential carrier body for strict pinning or the US prescreen.
BUSINESS_HINTS = ["business", "enterprise", "wholesale", "reseller",
                  "resale", "dedicated internet", "metro ethernet"]

def _isp_string(ia):
    ia = ia or {}
    return ((ia.get("isp") or "") + " " + (ia.get("org") or "") + " "
            + (ia.get("as") or "")).lower()

def _carrier_name_hit(cc, ia):
    """ISP/org/AS names cc's residential carrier body: a PREFERRED_ISP
    match with no mobile and no Business-line hint. Pure name check
    (no hard_ok requirement) so the US prescreen and shortlist
    ordering can use it before full scoring."""
    if (ia or {}).get("mobile"):
        return False
    isp = _isp_string(ia)
    if any(k in isp for k in MOBILE_CARRIER_HINTS):
        return False
    if any(k in isp for k in BUSINESS_HINTS):
        return False
    return any(k in isp for k in PREFERRED_ISP.get(cc, []))

def _datacenter_hit(isp_lower):
    """DATACENTER_HINTS match, with a Google Fiber exemption: the bare
    "google" hint exists for Google Cloud, but Google Fiber is a US
    consumer broadband carrier body."""
    for h in DATACENTER_HINTS:
        if h == "google" and "google fiber" in isp_lower:
            continue
        if h in isp_lower:
            return h
    return None

# An exit IP shared by this many distinct providers is a proxy-farm / NAT pool
# exit, not one household's line (the AS984 winner was shared by dozens).
SHARED_EXIT_REJECT = 4
# v3.10+merge (2026-12-22, free-home-line borrow #5): exit probe
# death timeout 6s (3s mis-kills slow residential lines) + one
# confirm retry before declaring dead (borrow #3 double evidence).
EXIT_PROBE_TIMEOUT_S = 6
EXIT_PROBE_CONFIRM_ATTEMPTS = 2

# Residential-hostname hints (tiebreak only, never a hard rule):
# consumer-line PTR patterns plus generic PPPoE/dynamic markers. A
# hostname with a positive hint and no datacenter hint earns
# hostname_bonus=0 in final_rank / shortlist ordering; everything
# else stays neutral (1). JP hints are v3.2's; US hints added v3.5.
JP_HOSTNAME_RESIDENTIAL_HINTS = [
    "pppoe", "flets", "hikari", "ocn.ne.jp", "biglobe.ne.jp", "bbtec.net",
    "asahi-net", "au-net.ne.jp", "eonet.ne.jp", "commufa", "nifty",
    "softbank", "nuro", "dialup", "dynamic", "dhcp", "cpe", "residential",
]
US_HOSTNAME_RESIDENTIAL_HINTS = [
    "cable", "dsl", "fiber", "fios", "xfinity", "spectrum", "res",
    "dyn", "pool", "dhcp", "cpe", "broadband", "hsd", "cmts",
    "uverse", "comcast", "charter", "cox", "centurylink", "frontier",
    "optimum", "mediacom", "windstream", "earthlink", "sparklight",
    "breezeline", "midco", "shentel", "ziply", "metronet", "astound",
    "rcn", "armstrong", "gfiber", "residential", "dynamic",
]
HOSTNAME_RESIDENTIAL_HINTS = {"JP": JP_HOSTNAME_RESIDENTIAL_HINTS,
                              "US": US_HOSTNAME_RESIDENTIAL_HINTS}
HOSTNAME_DATACENTER_HINTS = [
    "vps", "cloud", "server", "hosting", "dedicated", "datacenter",
    "data-center", "colo", "vds",
]
JP_HOSTNAME_DATACENTER_HINTS = HOSTNAME_DATACENTER_HINTS

def _hostname_hint_hit(h, hints):
    """Token-aware hint match (v3.5): a hint hits when a hostname
    token equals it or starts with it ("res" hits "res123" and
    "residential" but not "address"), or when a dotted/multiword
    hint appears verbatim ("ocn.ne.jp"). Plain substring matching
    false-positived short hints like "res" inside unrelated words."""
    tokens = [t for t in re.split(r"[^a-z0-9]+", h) if t]
    for hint in hints:
        if "." in hint or " " in hint or "-" in hint:
            if hint in h:
                return True
            continue
        if any(t == hint or t.startswith(hint) for t in tokens):
            return True
    return False

def hostname_bonus(hostname, cc="JP"):
    """0 = residential-looking PTR, 1 = neutral/unknown (tiebreak)."""
    h = (hostname or "").lower()
    if not h:
        return 1
    if _hostname_hint_hit(h, HOSTNAME_DATACENTER_HINTS):
        return 1
    hints = HOSTNAME_RESIDENTIAL_HINTS.get(cc, JP_HOSTNAME_RESIDENTIAL_HINTS)
    return 0 if _hostname_hint_hit(h, hints) else 1

def ip_api_reverse(ip):
    """Reverse-DNS hostname via a JP-only ip-api call (PH path untouched).
    Failure returns "" (unverified hostname, neutral bonus)."""
    try:
        data = get_json(f"http://ip-api.com/json/{ip}?fields=status,reverse")
        return data.get("reverse") or "" if data.get("status") == "success" else ""
    except Exception:
        return ""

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

def _location_ids(cc):
    loc_ids, seen_loc = [], set()
    for q in COUNTRIES[cc]["queries"]:
        for loc in locations(q):
            code = (loc.get("country_code") or "").lower()
            if code and code != cc.lower():
                continue
            lid = loc.get("location_id")
            if lid and lid not in seen_loc:
                seen_loc.add(lid); loc_ids.append(lid)
    return loc_ids

def _prov_rec(p):
    return {"client_id": p.get("client_id"),
            "location": (p.get("location") or {}).get("city") or (p.get("location") or {}).get("country")}

# Enumeration diagnostics from the last enumerate_providers call (screen
# copies this into results-<CC>.json; {} when enumeration was mocked).
ENUM_STATS = {}

def _enumerate_paginated(loc_ids, max_total, page=JP_ENUM_PAGE):
    """Full JP enumeration: page find-providers2 per location_id.

    v3.1 sent one combined specs list (all location_ids, count=30) and
    only ever surfaced 4 JP providers; a combined quality-ranked page
    can starve smaller locations. Paging each location separately with
    count=200 and exclude_client_ids until a page adds nothing walks
    the whole pool. Returns (providers, stats)."""
    seen, provs = set(), []
    per_loc = {}
    for lid in loc_ids:
        loc_new = 0
        pages = 0
        while len(provs) < max_total:
            pages += 1
            res = post("/network/find-providers2",
                       {"specs": [{"location_id": lid}],
                        "count": page, "rank_mode": "quality",
                        "exclude_client_ids": sorted(seen)}, KEY)
            new = 0
            for p in res.get("providers", []):
                cid = p.get("client_id")
                if cid and cid not in seen:
                    seen.add(cid); new += 1; loc_new += 1
                    provs.append(_prov_rec(p))
            if new == 0:
                break
        per_loc[lid] = {"providers": loc_new, "pages": pages}
        print(f"enumerate loc {lid}: +{loc_new} in {pages} page(s), total {len(provs)}")
        if len(provs) >= max_total:
            break
    stats = {"mode": "per-location-paginated", "page_size": page,
             "max_total": max_total, "locations": per_loc,
             "total": len(provs[:max_total]),
             "client_ids": sorted(seen)}
    return provs[:max_total], stats

def _interleave_by_location(provs):
    """Round-robin providers across their locations (v3.5): early
    test batches then span many locations instead of draining one
    location first, so strict early-stop and shared-exit counts see
    a geographically diverse sample from the start."""
    from collections import OrderedDict
    groups = OrderedDict()
    for p in provs:
        groups.setdefault(p.get("location"), []).append(p)
    out, idx = [], 0
    while len(out) < len(provs):
        progressed = False
        for g in groups.values():
            if idx < len(g):
                out.append(g[idx]); progressed = True
        if not progressed:
            break
        idx += 1
    return out

def _enumerate_dispersed(loc_ids, max_total, per_round=US_ENUM_PER_ROUND):
    """Multi-location dispersed sampling (v3.5 US): each round takes
    up to `per_round` new providers from EVERY location (one
    find-providers2 page per location, exclude_client_ids grows),
    instead of draining the first location to the ceiling the way
    round 1 did (200 providers, one location). Rounds continue
    until max_total or every location is exhausted. Providers are
    interleaved by location before returning. Returns (provs, stats)."""
    seen, provs = set(), []
    per_loc = {lid: {"providers": 0, "pages": 0} for lid in loc_ids}
    exhausted = set()
    rounds = 0
    while len(provs) < max_total and len(exhausted) < len(loc_ids):
        rounds += 1
        for lid in loc_ids:
            if lid in exhausted or len(provs) >= max_total:
                continue
            per_loc[lid]["pages"] += 1
            res = post("/network/find-providers2",
                       {"specs": [{"location_id": lid}],
                        "count": per_round, "rank_mode": "quality",
                        "exclude_client_ids": sorted(seen)}, KEY)
            new = 0
            for p in res.get("providers", []):
                cid = p.get("client_id")
                if cid and cid not in seen:
                    seen.add(cid); new += 1
                    per_loc[lid]["providers"] += 1
                    provs.append(_prov_rec(p))
            if new == 0:
                exhausted.add(lid)
        print(f"dispersed round {rounds}: total {len(provs)}, "
              f"locations exhausted {len(exhausted)}/{len(loc_ids)}")
    provs = _interleave_by_location(provs[:max_total])
    stats = {"mode": "multi-location-dispersed", "per_round": per_round,
             "rounds": rounds, "max_total": max_total,
             "locations": per_loc, "locations_exhausted": len(exhausted),
             "total": len(provs), "client_ids": sorted(seen)}
    return provs, stats

def enumerate_providers(cc, max_total=80):
    loc_ids = _location_ids(cc)
    if cc == "US":
        # v3.5: dispersed sampling across all US locations.
        provs, stats = _enumerate_dispersed(loc_ids, ENUM_MAX[cc])
        ENUM_STATS.clear(); ENUM_STATS.update(stats)
        return provs
    if cc in ENUM_MAX:
        # JP (v3.2): per-location paginated enumeration (small pool).
        provs, stats = _enumerate_paginated(loc_ids, ENUM_MAX[cc])
        ENUM_STATS.clear(); ENUM_STATS.update(stats)
        return provs
    # PH: v3.1 combined-specs enumeration, unchanged.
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
                provs.append(_prov_rec(p))
        print(f"enumerate round {round_+1}: +{new}, total {len(provs)}")
        if new == 0 or len(provs) >= max_total:
            break
    ENUM_STATS.clear()
    ENUM_STATS.update({"mode": "combined-specs", "total": len(provs[:max_total]),
                       "client_ids": sorted(seen)})
    return provs[:max_total]

class RateLimiter:
    """Thread-safe minimum-interval limiter for proxy creation.

    Serializes creation starts at least `interval` seconds apart across
    all worker threads, keeping the free-plan 5-creates/minute cap.
    The lock is held only to reserve the next slot; sleeping happens
    outside the lock so workers do not block each other."""
    def __init__(self, interval):
        self.interval = interval
        self._lock = threading.Lock()
        self._next_at = 0.0

    def acquire(self):
        with self._lock:
            now = time.time()
            start = max(now, self._next_at)
            self._next_at = start + self.interval
        wait = start - now
        if wait > 0:
            time.sleep(wait)

CREATE_LIMITER = RateLimiter(CREATE_MIN_INTERVAL)
# Bounds live test proxies at once; released only after deletion, so a
# slow delete cannot stack up proxies beyond the bound.
PROXY_SLOTS = threading.Semaphore(MAX_PARALLEL)

def create_proxy(client_id, attempts=3):
    """Return (proxy_client_dict, proxy_client_id).

    Creation goes through CREATE_LIMITER (5/min cap). Transient errors
    (e.g. a concurrent-create rejection while other test proxies are
    live) retry with backoff; every attempt is rate-limited too."""
    payload = {"proxy_config": {"initial_device_state": {"location": {"connect_location_id": {"client_id": client_id}}}}}
    last_err = None
    for attempt in range(attempts):
        CREATE_LIMITER.acquire()
        try:
            res = post("/network/auth-client", payload, KEY)
            if res.get("error"):
                raise RuntimeError(str(res["error"])[:200])
            pc = res.get("proxy_config_result") or {}
            if not pc.get("https_proxy_url"):
                # fall back to the documented subdomain form
                if pc.get("auth_token") and pc.get("proxy_host") and pc.get("https_proxy_port"):
                    pc["https_proxy_url"] = f"https://{pc['auth_token']}.{pc['proxy_host']}:{pc['https_proxy_port']}"
            return pc, res.get("client_id") or pc.get("client_id")
        except Exception as e:
            last_err = e
            if attempt + 1 < attempts:
                time.sleep(10)
    raise last_err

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

def _exit_once(proxy_url):
    """One exit-IP reading: 6s probe timeout, up to 2 attempts
    (second attempt is the confirm-before-dead retest)."""
    for attempt in range(EXIT_PROBE_CONFIRM_ATTEMPTS):
        try:
            data = json.loads(curl_via_proxy(proxy_url, API + "/my-ip-info",
                                             timeout=EXIT_PROBE_TIMEOUT_S))
            ip = (data.get("info") or {}).get("ip") or data.get("ip") or data.get("address") or ""
            if ip:
                return ip
        except Exception:
            pass
        if attempt + 1 < EXIT_PROBE_CONFIRM_ATTEMPTS:
            time.sleep(5)
    return ""

def exit_tests(proxy_url, times=3):
    ips = []
    for i in range(times):
        ips.append(_exit_once(proxy_url))
        if i + 1 < times:
            time.sleep(2)
    return ips

def quick_filter(cc, ia):
    """ip-api-only subset of score_candidate's hard rules (v3.1 fast path).

    Returns reject reasons ([] = pass to full test). Reason strings match
    score_candidate exactly, so a quick reject is a reject v3 would also
    have produced; it just skips the remaining readings and the
    Ping0/Scamalytics fetches."""
    if ia.get("status") != "success":
        return ["ip-api failed"]
    reasons = []
    if ia.get("countryCode") != cc: reasons.append(f"country {ia.get('countryCode')} != {cc}")
    if ia.get("hosting"): reasons.append("hosting=true")
    if ia.get("proxy"): reasons.append("proxy=true")
    isp = (ia.get("isp") or "") + " " + (ia.get("org") or "") + " " + (ia.get("as") or "")
    if _datacenter_hit(isp.lower()): reasons.append(f"datacenter-ish ISP: {isp[:60]}")
    asn = (ia.get("as") or "").split()[0].upper() if ia.get("as") else ""
    if asn in EXCLUDE_ASNS: reasons.append(f"excluded ASN {asn}")
    return reasons

def prescreen_reasons(cc, ia):
    """v3.5 US prescreen (ip-api only, runs after quick_filter): a US
    exit can strict-qualify only on a residential carrier body, so
    non-carrier / mobile / Business-line exits are rejected here
    before the full test spends Scamalytics/IPinfo/proxycheck quota
    on them. Returns [] = proceed to full test. US only; JP/PH keep
    their v3.4 paths (JP pool is tiny and tests in full)."""
    if cc != "US":
        return []
    if ia.get("status") != "success":
        return ["ip-api failed"]
    reasons = []
    if ia.get("mobile"):
        reasons.append("mobile=true (not a household landline)")
    isp = _isp_string(ia)
    if any(k in isp for k in MOBILE_CARRIER_HINTS):
        reasons.append(f"mobile carrier ISP: {isp[:60]}")
    if any(k in isp for k in BUSINESS_HINTS):
        reasons.append(f"business-line ISP: {isp[:60]}")
    if not any(k in isp for k in PREFERRED_ISP.get(cc, [])):
        reasons.append(f"ISP not a {cc} residential carrier body: {isp[:60]}")
    return reasons

def ip_api(ip):
    # v3.5: reverse PTR rides along in the same call (hostname tiebreak
    # and shortlist ordering no longer need a second ip-api request).
    try: return get_json(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,as,org,hosting,proxy,mobile,reverse")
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
    if _datacenter_hit(isp.lower()): reasons.append(f"datacenter-ish ISP: {isp[:60]}")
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

def _rebuild_rank(r):
    """rank = score base (8) + [provider_count] + [proxycheck risk if
    verified]. Rebuilt from fields each time, so repeated application
    (per-batch in v3.1) is idempotent instead of appending forever."""
    base = list(r.get("rank") or [])[:8]
    if len(base) < 8:
        base = base + [9] * (8 - len(base))
    rank = base + [r.get("exit_provider_count") or 1]
    pc = r.get("proxycheck") or {}
    if pc.get("verdict") is not None:
        try:
            rank.append(int(pc.get("risk") or 0))
        except (TypeError, ValueError):
            pass
    r["rank"] = rank
    return r

def apply_shared_exit_rule(results):
    """Reject/penalize exits shared by many providers (farm/NAT-pool signal).

    Mutates candidate records in place: sets exit_provider_count, adds a
    reject reason at >= SHARED_EXIT_REJECT providers, and rebuilds the
    rank tuple so 2-3-provider exits sort behind unique exits.
    Idempotent: safe to re-apply after each batch as counts grow."""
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
            reasons = r.setdefault("reasons", [])
            if not any("exit shared by" in x for x in reasons):
                reasons.append(f"exit shared by {n} providers (farm/NAT pool)")
            r["verdict"] = "reject: " + "; ".join(reasons)
        if r.get("rank") is not None:
            _rebuild_rank(r)
    return results

def _shortlist_key(cc, r):
    """Deep-intel ordering (v3.5): for strict countries, carrier-body
    exits first, then residential-hostname exits, then rank — quota
    goes to exits that can actually strict-qualify. Other countries
    keep the plain rank order."""
    if cc in STRICT_COUNTRIES:
        carrier = 0 if _carrier_name_hit(cc, r.get("ip_api")) else 1
        hb = r.get("hostname_bonus")
        hb = hb if hb in (0, 1) else 1
        return (carrier, hb, list(r.get("rank") or [9]))
    return (0, 1, list(r.get("rank") or [9]))

def _shortlist_exits(results, limit, cc=None):
    """Best distinct hard_ok exits by shortlist order, up to `limit`."""
    cands = sorted([r for r in results if r.get("hard_ok")],
                   key=lambda r: _shortlist_key(cc, r))
    seen_exit, exits = set(), []
    for r in cands:
        if r["exit_ip"] in seen_exit:
            continue
        seen_exit.add(r["exit_ip"])
        exits.append(r["exit_ip"])
        if len(exits) >= limit:
            break
    return exits

def _query_parallel(fn, ips, workers=3):
    """Query fn(ip) for each ip concurrently; returns {ip: result}."""
    out = {}
    if not ips:
        return out
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fn, ip): ip for ip in ips}
        for fut in as_completed(futs):
            out[futs[fut]] = fut.result()
    return out

def apply_proxycheck_shortlist(results, limit=PROXYCHECK_LIMIT, cache=None, cc=None):
    """Proxycheck only the best distinct exits (keyless quota ~100/day).

    Positive dirty evidence rejects the candidate; an unparsed/failed query
    leaves it unverified (recorded, never counted as safe). v3.1: queries
    run in parallel and results are cached by exit IP across batches, so
    re-applying after each batch never re-queries (quota-safe)."""
    cache = {} if cache is None else cache
    todo = [ip for ip in _shortlist_exits(results, limit, cc) if ip not in cache]
    cache.update(_query_parallel(proxycheck, todo))
    for r in results:
        pc = cache.get(r.get("exit_ip"))
        if pc is None:
            continue
        r["proxycheck"] = pc
        if r.get("hard_ok") and proxycheck_dirty(pc):
            r["hard_ok"] = False
            r["fully_verified"] = False
            reasons = r.setdefault("reasons", [])
            if not any("proxycheck dirty" in x for x in reasons):
                reasons.append(
                    f"proxycheck dirty: verdict={pc.get('verdict')} type={pc.get('type')} risk={pc.get('risk')}")
            r["verdict"] = "reject: " + "; ".join(reasons)
        if r.get("rank") is not None:
            _rebuild_rank(r)
    return results

def apply_ipinfo_shortlist(results, limit=IPINFO_LIMIT, cache=None, cc=None):
    """IPinfo privacy check on the best distinct hard_ok exits (v3).

    Flagged exits are downgraded, not rejected: IPinfo censuses most
    URnetwork exits, so rejecting every flagged exit could leave no
    candidate at all. final_rank() sorts unflagged first, then the most
    lightly flagged (freshest first_seen). Unverified stays unverified.
    v3.1: parallel queries with a per-run cache (see proxycheck above)."""
    cache = {} if cache is None else cache
    todo = [ip for ip in _shortlist_exits(results, limit, cc) if ip not in cache]
    cache.update(_query_parallel(ipinfo_privacy, todo))
    for r in results:
        ii = cache.get(r.get("exit_ip"))
        if ii is None:
            continue
        r["ipinfo"] = ii
        r["ipinfo_level"] = ipinfo_level(ii)
    return results

def count_level0_exits(results):
    """Distinct hard_ok exits verified IPinfo level 0 (early-stop signal)."""
    return len({r["exit_ip"] for r in results
                if r.get("hard_ok") and r.get("exit_ip")
                and ipinfo_level(r.get("ipinfo")) == 0})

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
    # v3.2: JP residential-hostname tiebreak (0 beats neutral 1). PH
    # records never set hostname_bonus, so PH ordering is unchanged.
    hb = r.get("hostname_bonus")
    hb = hb if hb in (0, 1) else 1
    return (level, age,
            at(0, 1), at(1, 1), at(2, 1), at(3, 0), at(4, 1),
            at(5, 50), at(6, 50), at(7, 50),
            r.get("exit_provider_count") or at(8, 1),
            hb, pc_business, pc_risk)

def _strict_blacklist_clean(r):
    """Positive-evidence blacklist cleanliness for strict pinning:
    Scamalytics actually parsed (fraud present) with no flag raised, and
    proxycheck verified not-dirty. Unparsed/unverified is NOT clean."""
    sc = r.get("scamalytics") or {}
    if sc.get("fraud") is None:
        return False
    flags = sc.get("flags") or {}
    if any(flags.get(k) for k in ("residential_proxy", "vpn", "tor", "datacenter")):
        return False
    pc = r.get("proxycheck") or {}
    if pc.get("verdict") is None or proxycheck_dirty(pc):
        return False
    return True

def _strict_isp_is_carrier(cc, r):
    """ISP is the residential carrier body itself: v3 hard rules passed
    (no hosting/proxy/datacenter-hint/excluded ASN) AND the ISP/org/AS
    names a known consumer broadband carrier for cc (PREFERRED_ISP)
    AND the exit is not a mobile line (ip-api mobile=true or a mobile
    carrier name; v3.4 US rule, applied to every strict country) AND
    not a Business/enterprise line of that brand (v3.5)."""
    if not r.get("hard_ok"):
        return False
    return _carrier_name_hit(cc, r.get("ip_api"))

def strict_gaps(cc, r, fraud_max=STRICT_FRAUD_MAX):
    """Missing strict criteria for cc ([] = fully qualified to pin).
    Target (user 2026-12-08 for JP, 2026-12-10 for US): IPinfo level 0
    + fraud<=10 + blacklists clean + residential carrier body ISP,
    all four required; unverified never counts as met. fraud_max is
    parameterized for the v3.6 US interim tier (<=20)."""
    gaps = []
    if not r.get("hard_ok"):
        gaps.append("v3 hard rules failed: " + "; ".join(r.get("reasons") or ["not hard_ok"]))
    level = ipinfo_level(r.get("ipinfo"))
    if level != 0:
        gaps.append(f"ipinfo level {level} != 0")
    fraud = (r.get("scamalytics") or {}).get("fraud")
    if fraud is None:
        gaps.append("fraud unverified")
    elif fraud > fraud_max:
        gaps.append(f"fraud {fraud} > {fraud_max}")
    if not _strict_blacklist_clean(r):
        gaps.append("blacklist not verified clean")
    if not _strict_isp_is_carrier(cc, r):
        gaps.append(f"ISP not a {cc} residential carrier body")
    return gaps

def strict_qualified(cc, r):
    return not strict_gaps(cc, r)

def interim_gaps(cc, r):
    """v3.6 US interim tier gaps: same four criteria as strict but
    fraud<=20 (user 2026-12-11 temporary口径). Non-interim
    countries never interim-qualify."""
    if cc not in INTERIM_COUNTRIES:
        return ["interim tier not enabled for " + cc]
    return strict_gaps(cc, r, fraud_max=INTERIM_FRAUD_MAX)

def interim_qualified(cc, r):
    return not interim_gaps(cc, r)

def tier_of(cc, r):
    """Binding tier of a tested record: 'strict', 'interim' or None."""
    if strict_qualified(cc, r):
        return "strict"
    if interim_qualified(cc, r):
        return "interim"
    return None

def count_interim_qualified(cc, results):
    return len({r["exit_ip"] for r in results
                if r.get("exit_ip") and interim_qualified(cc, r)})

def _interim_candidates(cc, cands, priority_ids=()):
    """Interim-qualified candidates in bind order (v3.6): priority
    providers first (previous round's target / previous winner, so
    the known-good interim exit is rebound before strangers), then
    fraud ascending, then rank. Strict candidates are excluded —
    they bind through the strict loop first."""
    pri = [p for p in priority_ids if p]
    pool = [r for r in cands
            if interim_qualified(cc, r) and not strict_qualified(cc, r)]
    def key(r):
        fraud = (r.get("scamalytics") or {}).get("fraud")
        return (0 if r.get("client_id") in pri else 1,
                fraud if fraud is not None else 99,
                list(r.get("rank") or [9]))
    return sorted(pool, key=key)

def _prior_interim_target(cc):
    """Provider client_id of the previous round's interim target
    exit (US: Comcast 73.34.25.91), from the prior results file's
    closest/candidates records; None when unknown."""
    if cc not in INTERIM_COUNTRIES:
        return None
    prior = _load_prior(cc)
    for r in (prior.get("closest") or []) + (prior.get("candidates") or []):
        if r.get("exit_ip") == INTERIM_TARGET_EXIT and r.get("client_id"):
            return r["client_id"]
    return None

def _iso_utc(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))

def _now_iso():
    return _iso_utc(time.time())

def _parse_iso_epoch(value):
    """Epoch seconds for an ISO-8601 timestamp, else None. Naive
    values are read as UTC (every timestamp this script writes is
    UTC 'Z' format)."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        import datetime
        dt = datetime.datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except (ValueError, OverflowError, OSError):
        return None

def _last_upgrade_search(prior, now=None):
    """(epoch, iso, source_field) of the last strict-upgrade search.

    Primary source is last_upgrade_search_at (v3.8, stamped by
    screen()/bind_provider(), preserved by healthy monitor writes).
    Fallback is the prior results checked_at: pre-v3.8 that file was
    last written by the screen/bind that bound the current exit, so
    seeding from it keeps the 24h gate honest without a deploy-time
    churn; it also bounds the delay after a manual bind or a
    strict->interim degradation to at most 24h. Timestamps more
    than UPGRADE_SEARCH_CLOCK_SKEW_S in the future are invalid (a
    corrupt far-future value must not block the hunt until then).
    (None, None, None) when nothing usable is recorded."""
    now = time.time() if now is None else now
    prior = prior or {}
    for field in ("last_upgrade_search_at", "checked_at"):
        ts = _parse_iso_epoch(prior.get(field))
        if ts is not None and ts <= now + UPGRADE_SEARCH_CLOCK_SKEW_S:
            return ts, _iso_utc(ts), field
    return None, None, None

def _upgrade_search_due(prior, now=None):
    """(due, last_iso, source_field) for the v3.8 24h gate. No
    usable timestamp counts as due: conservative for the strict
    hunt (never silently stop hunting on corrupt state), and the
    screen it triggers stamps last_upgrade_search_at, so it fires
    once, not every monitor cycle."""
    now = time.time() if now is None else now
    ts, iso, source = _last_upgrade_search(prior, now)
    if ts is None:
        return True, None, None
    return (now - ts >= UPGRADE_SEARCH_MIN_INTERVAL_S), iso, source


TIER_RANK = {None: 0, "interim": 1, "strict": 2}

def may_replace(incumbent_tier, candidate_tier, incumbent_alive=True):
    """Anti-downgrade rebind (borrow #1): a qualified incumbent is
    only replaced by same-or-higher tier; lower tier is recorded as
    candidate only. Dead/no incumbent -> any qualified candidate."""
    if candidate_tier is None:
        return False
    if not incumbent_alive or incumbent_tier is None:
        return True
    return TIER_RANK.get(candidate_tier, 0) >= TIER_RANK.get(incumbent_tier, 0)

def _positive_failure(cc, rec):
    """Measured disqualifier present (vs merely unverified intel)."""
    if not rec.get("hard_ok"):
        return True
    if ipinfo_level(rec.get("ipinfo")) > 1:
        return True
    sc = rec.get("scamalytics") or {}
    if sc.get("fraud") is not None and sc["fraud"] > INTERIM_FRAUD_MAX:
        return True
    if any((sc.get("flags") or {}).get(k) for k in
           ("residential_proxy", "vpn", "tor", "datacenter")):
        return True
    pc = rec.get("proxycheck") or {}
    if pc.get("verdict") is not None and proxycheck_dirty(pc):
        return True
    if cc in STRICT_COUNTRIES and not _strict_isp_is_carrier(cc, rec):
        return True
    return False

def _measurement_path_failed(rec):
    """Borrow #3 loud failure: every intel source unverified means
    the measurement path itself may be broken; never reject a
    candidate on unmeasured scores."""
    ii = rec.get("ipinfo") or {}
    sc = rec.get("scamalytics") or {}
    pc = rec.get("proxycheck") or {}
    return (not ii.get("verified") and sc.get("fraud") is None
            and pc.get("verdict") is None)

def _unverified_only_interim(cc, rec, prior):
    """v3.10: True when every interim gap is unverified intel (no
    positive failure) and prior state shows this same exit already
    bound/restored as interim. Positive failures return False."""
    if _positive_failure(cc, rec):
        return False
    prior = prior or {}
    if not (prior.get("bound_tier") == "interim"
            or prior.get("status") == f"no_strict_{cc.lower()}_candidate"):
        return False
    winner = prior.get("winner") or {}
    if winner.get("exit_ip") and rec.get("exit_ip") \
            and winner["exit_ip"] != rec["exit_ip"]:
        return False
    return True

def _unverified_only_incumbent(cc, rec, prior):
    """Generalized loud-failure guard: bound incumbent, same exit,
    no positive failure, intel merely unverified -> keep proxy and
    credentials; recheck next cycle. Never churn on 429."""
    if _positive_failure(cc, rec):
        return False
    prior = prior or {}
    winner = prior.get("winner") or {}
    if not winner.get("exit_ip"):
        return False
    if rec.get("exit_ip") and winner["exit_ip"] != rec["exit_ip"]:
        return False
    return _measurement_path_failed(rec) or ipinfo_level(rec.get("ipinfo")) == 1

def _gaps_unverified_only(gaps):
    """v3.11: True when every gap is unverified intel (IPinfo 429 /
    fraud or blacklist lookup missing), no measured failure. A
    candidate qualified at test time whose bind retest only lost
    intel verification must stay bound (bound_unverified_scores),
    never be deleted into an empty slot -- 2026-12-23 US incident:
    strict-qualified binds were released on level-1 (429) gaps."""
    if not gaps:
        return False
    return all(("level 1" in g or "unverified" in g
                or "not verified clean" in g) for g in gaps)

def _fallback_candidates(cc, cands):
    """v3.11 never-empty fallback: hard_ok, carrier body, fraud
    measured <= interim max, IPinfo level <=1 (unverified ok,
    flagged not), no positive failure. Used only when no strict/
    interim bind succeeded and no previous binding can restore."""
    out = []
    for r in cands:
        fraud = (r.get("scamalytics") or {}).get("fraud")
        if fraud is None or fraud > INTERIM_FRAUD_MAX:
            continue
        if ipinfo_level(r.get("ipinfo")) > 1:
            continue
        if _positive_failure(cc, r):
            continue
        out.append(r)
    return sorted(out, key=lambda r: ((r.get("scamalytics") or {}).get("fraud", 99),
                                      list(r.get("rank") or [9])))

def _strict_monitor_decision(cc, rec, prior, now=None):
    """Strict-country monitor decision (v3.6 three-state, v3.8 gate).

    Returns (action, gaps, tier):
    - ("healthy", [], "strict"): bound exit meets every strict
      criterion; keep it.
    - ("healthy", gaps, "interim"): US exit is interim-qualified
      and the last strict-upgrade search was <24h ago; keep it and
      leave the proxy/credentials untouched (v3.8 anti-churn gate).
    - ("search_upgrade", gaps, "interim"): US exit is interim-
      qualified and an upgrade search is due (>=24h since the last,
      or no usable timestamp); screen runs, strict replaces interim
      when found, otherwise the interim exit is rebound/restored.
    - ("healthy_known", gaps, None): legacy JP case — gaps already
      recorded by a no-strict-candidate screen; do not churn.
    - ("rescreen", gaps, None): below interim / new failure;
      re-screen immediately, gate or no gate."""
    gaps = strict_gaps(cc, rec)
    if not gaps:
        return ("healthy", gaps, "strict")
    if interim_qualified(cc, rec):
        due, _, _ = _upgrade_search_due(prior, now)
        return ("search_upgrade" if due else "healthy", gaps, "interim")
    if cc in INTERIM_COUNTRIES and _unverified_only_interim(cc, rec, prior):
        # v3.10 anti-churn: unverified != failed; keep credentials
        # inside the 24h gate, daily upgrade search when due.
        due, _, _ = _upgrade_search_due(prior, now)
        return ("search_upgrade" if due else "healthy", gaps, "interim")
    if _unverified_only_incumbent(cc, rec, prior):
        # Borrow #3: measurement path unverified, no positive
        # failure, same bound exit -> healthy, recheck next cycle.
        return ("healthy", gaps, (prior or {}).get("bound_tier"))
    if cc not in INTERIM_COUNTRIES:
        prior_gaps = (prior or {}).get("strict_gaps")
        known = (prior_gaps == gaps
                 or (prior or {}).get("status") == f"no_strict_{cc.lower()}_candidate")
        if known:
            return ("healthy_known", gaps, None)
    return ("rescreen", gaps, None)

def count_strict_qualified(cc, results):
    """Distinct hard_ok exits meeting every strict criterion (US
    early-stop signal; JP tests its full small pool)."""
    return len({r["exit_ip"] for r in results
                if r.get("exit_ip") and strict_qualified(cc, r)})

# v3.2/v3.3 JP names kept as compat wrappers.
def _jp_blacklist_clean(r):
    return _strict_blacklist_clean(r)

def _jp_isp_is_carrier(r):
    return _strict_isp_is_carrier("JP", r)

def jp_pin_gaps(r):
    return strict_gaps("JP", r)

def jp_pin_qualified(r):
    return strict_qualified("JP", r)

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
    """Test one provider (v3.1: quick filter, then full test).

    Quick stage: 1 exit reading + ip-api hard rules (quick_filter).
    Quick rejects skip the remaining readings and the Ping0/Scamalytics
    fetches. Full stage is exactly v3: 3 stable readings total, Ping0 +
    Scamalytics (fetched concurrently), score_candidate verdict.
    Runs under PROXY_SLOTS so live test proxies stay bounded."""
    rec = {"client_id": p["client_id"], "location": p.get("location")}
    pc_id = None
    with PROXY_SLOTS:
        try:
            pc, pc_id = create_proxy(p["client_id"])
            rec["proxy_id"] = pc.get("proxy_id")
            url = pc.get("https_proxy_url", "")
            if not url:
                rec["verdict"] = "reject: no https_proxy_url"
                return rec
            time.sleep(3)
            ip1 = _exit_once(url)
            rec["exit_ips"] = [ip1]
            if not ip1:
                rec["verdict"] = "reject: exit unstable/timeout"
                return rec
            ia = ip_api(ip1); rec["ip_api"] = ia
            qreasons = quick_filter(cc, ia)
            if qreasons:
                rec["exit_ip"] = ip1
                rec["hard_ok"] = False; rec["fully_verified"] = False
                rec["reasons"] = qreasons
                rec["verdict"] = "reject: " + "; ".join(qreasons)
                rec["quick_reject"] = True
                return rec
            pre = prescreen_reasons(cc, ia)
            if pre:
                # v3.5 US: cannot strict-qualify (not a residential
                # carrier body); skip the full test and all deep
                # intel. Recorded with ip_api + hostname so the
                # closest-gaps report still shows why.
                rec["exit_ip"] = ip1
                rec["hard_ok"] = False; rec["fully_verified"] = False
                rec["reasons"] = pre
                rec["verdict"] = "prescreen reject: " + "; ".join(pre)
                rec["prescreen_reject"] = True
                rec["hostname"] = ia.get("reverse") or ""
                rec["hostname_bonus"] = hostname_bonus(rec["hostname"], cc)
                return rec
            ips = [ip1] + exit_tests(url, 2)
            rec["exit_ips"] = ips
            uniq = sorted(set(i for i in ips if i))
            if len(uniq) != 1:
                rec["verdict"] = "reject: exit unstable/timeout"
                return rec
            ip = uniq[0]; rec["exit_ip"] = ip
            with ThreadPoolExecutor(max_workers=2) as ex:
                f_p0 = ex.submit(ping0, ip)
                f_sc = ex.submit(scamalytics, ip)
                p0 = f_p0.result(); sc = f_sc.result()
            rec["ping0"] = p0; rec["scamalytics"] = sc
            hard_ok, fully, rank, reasons = score_candidate(cc, ia, p0, sc)
            if cc in STRICT_COUNTRIES and hard_ok:
                # Residential-hostname tiebreak signal (v3.2 JP,
                # v3.5 US too). The PTR now rides along in ip_api's
                # reverse field; fall back to the dedicated call
                # only when it is missing (older ip_api shape).
                rec["hostname"] = ia.get("reverse") or ip_api_reverse(ip)
                rec["hostname_bonus"] = hostname_bonus(rec["hostname"], cc)
            rec["hard_ok"] = hard_ok; rec["fully_verified"] = fully
            rec["rank"] = list(rank); rec["reasons"] = reasons
            rec["verdict"] = "candidate" if hard_ok else "reject: " + "; ".join(reasons or ["fraud>25"])
            return rec
        except Exception as e:
            rec["verdict"] = f"reject: {str(e)[:160]}"
            return rec
        finally:
            # always free the test slot; winner is rebuilt later
            delete_proxy(pc_id)

def test_providers_parallel(cc, provs):
    """Test a batch concurrently; results keep provider order."""
    results = [None] * len(provs)
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as ex:
        futs = {ex.submit(test_provider, cc, p): i for i, p in enumerate(provs)}
        for fut in as_completed(futs):
            rec = fut.result()
            results[futs[fut]] = rec
            print(json.dumps(rec, ensure_ascii=False)[:300])
    return results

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
    if cc in STRICT_COUNTRIES:
        rec["hostname"] = ia.get("reverse") or ip_api_reverse(uniq[0])
        rec["hostname_bonus"] = hostname_bonus(rec["hostname"], cc)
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
    # v3.1: 180s delayed retest (v3 waited 600s). The 6-hourly monitor
    # re-verifies the bound exit, so a shorter bind-time wait trades a
    # little bind-time confidence for 7 minutes per bind attempt.
    print(f"waiting {RETEST_WAIT_S}s for retest...")
    time.sleep(RETEST_WAIT_S)
    rec["retest_wait_s"] = RETEST_WAIT_S
    rec["retest_3min"] = exit_tests(url, 3)
    rec["retest_10min"] = rec["retest_3min"]  # v3 field name, kept for compat
    uniq2 = sorted(set(i for i in rec["retest_10min"] if i))
    rec["speed"] = speed_test(url)
    if uniq2 != [uniq[0]]:
        delete_proxy(pc_id)
        return "bound_but_retest_failed", rec
    return ("bound" if fully else "bound_unverified_scores"), rec

def _load_prior(cc):
    try:
        with open(f"results-{cc}.json") as f:
            return json.load(f)
    except Exception:
        return {}

def _tested_path(cc):
    return f"tested-{cc}.json"

def _load_tested(cc):
    """v3.7: persisted per-provider test memory (tested-<CC>.json).

    Shape: {client_id: {"exit_ip":..., "ipinfo_level":...,
    "skip_class": "farm"|"datacenter"|None, "checked_at": iso}}.
    Missing/corrupt file -> {} (screen behaves as v3.6)."""
    try:
        with open(_tested_path(cc)) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}

def _save_tested(cc, tested):
    with open(_tested_path(cc), "w") as f:
        json.dump(tested, f, ensure_ascii=False, indent=1, sort_keys=True)

def _tested_skip_class(r):
    """Classify a tested record for future skipping (v3.7).

    "farm": IPinfo level 3 (named VPN exit — the UR farm signature).
    "datacenter": quick-rejected on hosting/proxy/datacenter-ISP
    evidence (the provider device sits on a datacenter IP).
    None: worth retesting (residential-looking or unverified)."""
    lvl = r.get("ipinfo_level")
    if lvl is None:
        lvl = ipinfo_level(r.get("ipinfo"))
    if lvl == 3:
        return "farm"
    reasons = " ".join(r.get("reasons") or [])
    if r.get("quick_reject") and ("hosting=true" in reasons
                                 or "proxy=true" in reasons
                                 or "datacenter" in reasons):
        return "datacenter"
    return None

def _record_tested(tested, results):
    """Merge this round's results into the tested memory (v3.7)."""
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for r in results:
        cid = r.get("client_id")
        if not cid:
            continue
        lvl = r.get("ipinfo_level")
        if lvl is None:
            lvl = ipinfo_level(r.get("ipinfo"))
        tested[cid] = {"exit_ip": r.get("exit_ip"),
                       "ipinfo_level": lvl,
                       "skip_class": _tested_skip_class(r),
                       "checked_at": now}
    return tested

def _tested_age_days(rec):
    try:
        t = time.strptime(rec.get("checked_at") or "", "%Y-%m-%dT%H:%M:%SZ")
        return (time.time() - time.mktime(t)) / 86400.0
    except Exception:
        return 9999.0

def _filter_tested(cc, provs, tested, keep_ids=()):
    """Drop providers already measured as farms/datacenter (v3.7).

    Priority providers (interim target / previous winner) are never
    skipped. Returns (kept, skipped_count)."""
    if cc not in TESTED_SKIP_COUNTRIES:
        return provs, 0
    keep = {k for k in keep_ids if k}
    out, skipped = [], 0
    for p in provs:
        cid = p.get("client_id")
        rec = tested.get(cid) or {}
        if (cid not in keep and rec.get("skip_class")
                and _tested_age_days(rec) <= TESTED_SKIP_DAYS):
            skipped += 1
            continue
        out.append(p)
    return out, skipped

def _previous_winner(cc):
    """Previous bound provider from results-<CC>.json (for JP restore).

    v3.3: accept every shape the results file can take. A healthy
    monitor run rewrites results-<CC>.json as a status record; the
    winner record must survive that rewrite (monitor now preserves
    it), and restore/screen records nest the provider id in
    different places. Losing this id means a JP screen cannot
    restore the locked provider and would leave JP unbound."""
    prior = _load_prior(cc)
    w = prior.get("winner") or {}
    restore = prior.get("restore") or {}
    strict_prev = ((prior.get(f"strict_{cc.lower()}") or {}).get("previous") or {})
    cid = (w.get("client_id") or prior.get("client_id")
           or restore.get("client_id") or strict_prev.get("client_id"))
    if not cid:
        return None
    return {"client_id": cid,
            "exit_ip": w.get("exit_ip") or prior.get("exit_ip") or restore.get("exit_ip"),
            "ipinfo": w.get("ipinfo") or prior.get("ipinfo") or restore.get("ipinfo"),
            "ipinfo_level": w.get("ipinfo_level", prior.get("ipinfo_level", restore.get("ipinfo_level"))),
            # v3.11: anti-downgrade needs the incumbent tier; without
            # it may_replace() always saw None and never blocked.
            "bound_tier": w.get("bound_tier") or prior.get("bound_tier"),
            "checked_at": prior.get("checked_at")}

def _provider_client_id_of(row):
    """Provider (device) client_id a bound proxy is pinned to, if the
    proxy row exposes it (proxy_config ... connect_location_id)."""
    found = []
    def walk(x):
        if isinstance(x, dict):
            cl = x.get("connect_location_id")
            if isinstance(cl, dict) and cl.get("client_id"):
                found.append(cl["client_id"])
            for val in x.values():
                walk(val)
        elif isinstance(x, list):
            for val in x:
                walk(val)
    walk(row)
    return found[0] if found else None

def _prev_from_current_proxy(cc):
    """Fallback: identify the locked provider from the live bound
    proxy itself, for results files written before v3.3 preserved
    the winner record."""
    prior = _load_prior(cc)
    for row in list_proxies():
        cid = _provider_client_id_of(row)
        if cid:
            return {"client_id": cid, "exit_ip": prior.get("exit_ip"),
                    "ipinfo": prior.get("ipinfo"),
                    "ipinfo_level": prior.get("ipinfo_level")}
    return None

def _restore_previous(prev):
    """Re-bind the previous provider and verify its exit (strict rule:
    when no pristine candidate exists, the current exit stays instead
    of being replaced by a flagged one). Returns (restored, rec)."""
    rec = {"client_id": prev["client_id"], "previous_exit_ip": prev.get("exit_ip")}
    # Carry the previous IPinfo state forward so monitor() does not treat
    # the restored (already-flagged) exit as newly flagged and churn.
    if prev.get("ipinfo") is not None:
        rec["ipinfo"] = prev["ipinfo"]
    if prev.get("ipinfo_level") is not None:
        rec["ipinfo_level"] = prev["ipinfo_level"]
    try:
        pc, pc_id = create_proxy(prev["client_id"])
        rec["proxy_id"] = pc.get("proxy_id")
        url = pc.get("https_proxy_url", "")
        if not url:
            delete_proxy(pc_id)
            rec["restore_error"] = "no https_proxy_url"
            return False, rec
        time.sleep(3)
        ips = exit_tests(url, 3)
        rec["restore_exit_ips"] = ips
        uniq = sorted(set(i for i in ips if i))
        if len(uniq) != 1:
            delete_proxy(pc_id)
            rec["restore_error"] = "exit unstable/timeout"
            return False, rec
        rec["exit_ip"] = uniq[0]
        rec["exit_matches_previous"] = (uniq[0] == prev.get("exit_ip"))
        return True, rec
    except Exception as e:
        rec["restore_error"] = str(e)[:160]
        return False, rec

def _restore_previous_jp(prev):
    return _restore_previous(prev)

def _closest_entries(cc, results, n=3):
    """Closest near-misses for the no-qualified report (v3.5): every
    record with a measured exit is gap-scored (prescreen rejects
    included — their gaps show exactly which strict criteria were
    never even reachable), distinct exits ordered by fewest gaps,
    then rank. Unverified criteria count as gaps, never as met."""
    scored = []
    seen_exit = set()
    recs = [r for r in results if r.get("exit_ip")]
    recs.sort(key=lambda r: (len(strict_gaps(cc, r)),
                             list(r.get("rank") or [9])))
    for r in recs:
        if r["exit_ip"] in seen_exit:
            continue
        seen_exit.add(r["exit_ip"])
        ia = r.get("ip_api") or {}
        scored.append({
            "client_id": r.get("client_id"), "exit_ip": r.get("exit_ip"),
            "isp": ia.get("isp"), "org": ia.get("org"),
            "ipinfo_level": ipinfo_level(r.get("ipinfo")),
            "fraud": (r.get("scamalytics") or {}).get("fraud"),
            "proxycheck_risk": (r.get("proxycheck") or {}).get("risk"),
            "hostname": r.get("hostname"),
            "prescreen_reject": bool(r.get("prescreen_reject")),
            "gaps": strict_gaps(cc, r)})
        if len(scored) >= n:
            break
    return scored

def _write_checkpoint(cc, results, provs, early_stopped, t_start):
    """v3.5: persist partial screen state after every batch so a
    workflow timeout cannot lose the round. The final write in
    screen() overwrites this; a killed run leaves the checkpoint
    (status screening_in_progress) for the publish job to commit."""
    _prior_ck = _load_prior(cc)
    ck = {"country": cc,
          "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
          "status": "screening_in_progress",
          # v3.11: a killed run must not erase the incumbent record
          # the next screen needs for restore.
          "winner": _prior_ck.get("winner"),
          "bound_tier": _prior_ck.get("bound_tier"),
          "providers_tested": len(results),
          "providers_enumerated": len(provs),
          "early_stopped": early_stopped,
          "elapsed_s": round(time.time() - t_start, 1),
          "candidates": results,
          "enumeration": dict(ENUM_STATS)}
    if cc in INTERIM_COUNTRIES:
        # v3.8: a killed screen still stamps the upgrade-search
        # gate, so the next monitor does not immediately re-churn.
        ck["last_upgrade_search_at"] = _now_iso()
    if cc in STRICT_COUNTRIES:
        ck[f"strict_{cc.lower()}"] = {
            "criteria": f"ipinfo level 0 + fraud<={STRICT_FRAUD_MAX} + blacklists clean + {cc} residential carrier body ISP",
            "qualified": count_strict_qualified(cc, results),
        }
        if cc in INTERIM_COUNTRIES:
            ck["interim"] = {
                "criteria": f"ipinfo level 0 + fraud<={INTERIM_FRAUD_MAX} + blacklists clean + {cc} residential carrier body ISP (temporary, user 2026-12-11)",
                "qualified": count_interim_qualified(cc, results),
                "target_exit": INTERIM_TARGET_EXIT,
            }
        ck["closest"] = _closest_entries(cc, results)
    try:
        with open(f"results-{cc}.json", "w") as f:
            json.dump(ck, f, ensure_ascii=False, indent=1)
    except Exception as e:
        print(f"checkpoint write failed: {str(e)[:120]}")

def bind_provider(cc, client_id):
    """v3.7 bind mode: test + bind one named provider directly.

    Built for the US interim target (round-2 closest #1, Comcast
    73.34.25.91): enumeration rounds kept missing the provider, so
    bind it by client_id instead of sampling. The provider is fully
    tested (3 exit readings + deep intel), then bound under the
    strict tier when it qualifies, else the US interim tier
    (level 0 + fraud<=20 + blacklists clean + carrier body).
    Returns True when a winner is bound. On any failure the test
    proxy is deleted, the previous binding is restored when known,
    and results-<CC>.json records the actual exit + gaps; the CLI
    then falls back to a full screen()."""
    t_start = time.time()
    if not client_id or client_id == "auto":
        client_id = _prior_interim_target(cc)
    final = {"country": cc, "mode": "bind",
             "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "bind_target_client_id": client_id,
             "bind_target_exit": INTERIM_TARGET_EXIT if cc in INTERIM_COUNTRIES else None}
    if cc in INTERIM_COUNTRIES:
        # v3.8: bind rebuilds the proxy (new credentials), so gate
        # the next strict-upgrade search 24h out instead of letting
        # the next monitor churn the freshly bound interim exit.
        final["last_upgrade_search_at"] = final["checked_at"]
    if not client_id:
        final["status"] = "bind_no_target"
        final["note"] = "no client_id given and none found in prior results"
        with open(f"results-{cc}.json", "w") as f:
            json.dump(final, f, ensure_ascii=False, indent=1)
        print(json.dumps(final)[:400])
        return False
    prev = _previous_winner(cc) or _prev_from_current_proxy(cc)
    for row in list_proxies():
        print("clearing pre-existing proxy", proxy_client_id_of(row))
        delete_proxy(proxy_client_id_of(row))
    rec = test_provider(cc, {"client_id": client_id, "location": None})
    results = apply_shared_exit_rule([rec])
    results = apply_proxycheck_shortlist(
        results, limit=PROXYCHECK_LIMIT_US if cc == "US" else PROXYCHECK_LIMIT, cc=cc)
    results = apply_ipinfo_shortlist(
        results, limit=IPINFO_LIMIT_US if cc == "US" else IPINFO_LIMIT, cc=cc)
    rec = results[0]
    if rec.get("hard_ok"):
        rec["rank"] = list(final_rank(rec))
    tested = _record_tested(_load_tested(cc), results)
    _save_tested(cc, tested)
    final["candidates"] = results
    final["providers_tested"] = 1
    tier = tier_of(cc, rec) if rec.get("hard_ok") else None
    final["bind_tier_candidate"] = tier
    if tier:
        status, winner = bind_winner(cc, rec)
        gaps_fn = strict_gaps if tier == "strict" else interim_gaps
        gaps = gaps_fn(cc, winner) if status in ("bound", "bound_unverified_scores") else ["bind failed"]
        if status in ("bound", "bound_unverified_scores") and not gaps:
            winner.pop("proxy_client_id", None)
            winner["bound_tier"] = tier
            final["winner"] = winner
            final["status"] = status
            final["bound_tier"] = tier
            final["elapsed_s"] = round(time.time() - t_start, 1)
            with open(f"results-{cc}.json", "w") as f:
                json.dump(final, f, ensure_ascii=False, indent=1)
            print("bind status:", status, "tier:", tier, "exit:", winner.get("exit_ip"))
            return True
        if status in ("bound", "bound_unverified_scores"):
            print(f"{cc} bind not qualified ({gaps}); releasing")
            delete_proxy(winner.get("proxy_client_id"))
        final["bind_gaps"] = gaps
        final["winner"] = {k: v for k, v in winner.items() if k != "proxy_client_id"}
    else:
        final["bind_gaps"] = (strict_gaps(cc, rec) if cc in STRICT_COUNTRIES
                              else [rec.get("verdict") or "not qualified"])
        if cc in INTERIM_COUNTRIES:
            final["bind_gaps_interim"] = interim_gaps(cc, rec)
    final["status"] = "bind_not_qualified"
    final["closest"] = _closest_entries(cc, results)
    if prev:
        restored, rrec = _restore_previous(prev)
        final["restored_previous"] = restored
        final["restore"] = rrec
        if restored:
            final["winner"] = rrec
    else:
        final["restored_previous"] = False
        final["restore"] = {"restore_error": "no previous winner recorded"}
    final["elapsed_s"] = round(time.time() - t_start, 1)
    with open(f"results-{cc}.json", "w") as f:
        json.dump(final, f, ensure_ascii=False, indent=1)
    print("bind status: bind_not_qualified", final.get("bind_gaps"))
    return False

def screen(cc):
    t_start = time.time()
    strict = cc in STRICT_COUNTRIES
    # Strict countries: remember the currently bound provider before
    # clearing, so it can be restored if no pristine candidate is found.
    prev = _previous_winner(cc) if strict else None
    if strict and prev is None:
        prev = _prev_from_current_proxy(cc)
    if strict and prev is None and list_proxies():
        # A proxy is bound (locked) but its provider cannot be
        # identified, so a screen could not restore it if no pristine
        # candidate appears. Never dismantle the lock blind: abort
        # before clearing anything and report for a human decision.
        final = {"country": cc,
                 "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "status": f"{cc.lower()}_prev_unknown_abort",
                 "note": f"bound {cc} proxy exists but previous provider id "
                         f"unavailable; screen aborted before clearing, "
                         f"current {cc} node untouched"}
        if cc in INTERIM_COUNTRIES:
            # v3.8: stamp the gate (abort deletes nothing, but a
            # gated monitor must not retry the abort every 6h) and
            # keep prior records instead of erasing them.
            final["last_upgrade_search_at"] = _now_iso()
            prior = _load_prior(cc)
            for k in ("winner", "enumeration", "interim", "bound_tier"):
                if k in prior:
                    final[k] = prior[k]
        with open(f"results-{cc}.json", "w") as f:
            json.dump(final, f, ensure_ascii=False, indent=1)
        print(json.dumps(final)[:400])
        return
    had_bound_proxy = bool(list_proxies())
    # clear leftovers from earlier runs so the free slot is free
    for row in list_proxies():
        print("clearing pre-existing proxy", proxy_client_id_of(row))
        delete_proxy(proxy_client_id_of(row))
    provs = enumerate_providers(cc)
    print(f"{cc}: {len(provs)} providers")
    if strict and prev and not had_bound_proxy and \
            prev.get("client_id") not in {p.get("client_id") for p in provs}:
        # Stale winner record (e.g. JP results from the retired
        # account-2 era, provider long gone) with nothing actually
        # bound on this account: do not try to restore it.
        # v3.11: only when the record is OLD. Monitor-triggered
        # screens also arrive with nothing bound (monitor used to
        # delete first; enumeration is a sample, incumbent may be
        # absent) -- dropping a recent incumbent there left US
        # unbound on 2026-12-23. Restore binds by client_id and
        # does not need enumeration presence.
        _prev_ts = _parse_iso_epoch(prev.get("checked_at"))
        if _prev_ts is None or time.time() - _prev_ts > 7 * 86400:
            print(f"{cc}: dropping stale previous winner not in pool")
            prev = None
        else:
            print(f"{cc}: keeping recent previous winner not enumerated")
    tested = _load_tested(cc)
    # v3.6: test the interim target provider (previous round's
    # closest #1) and the previous winner first, so a known
    # interim-qualified exit is measured before the time budget
    # is spent on strangers.
    _prio_ids = [x for x in (_prior_interim_target(cc),
                             (prev or {}).get("client_id")) if x]
    if _prio_ids:
        provs.sort(key=lambda p: 0 if p.get("client_id") in _prio_ids else 1)
        print(f"{cc}: priority providers first: {_prio_ids}")
    # v3.7: skip providers already measured as farms/datacenter so
    # the time budget reaches unmeasured providers (priority ids kept).
    provs, tested_skipped = _filter_tested(cc, provs, tested, _prio_ids)
    if tested_skipped:
        print(f"{cc}: skipped {tested_skipped} known farm/datacenter providers (tested memory)")
    results = []
    pc_cache, ii_cache = {}, {}
    early_stopped = False
    time_budget_stopped = False
    _write_checkpoint(cc, results, provs, early_stopped, t_start)
    # Test in batches; after each batch refresh the intel rules on what
    # is tested so far and stop once enough level-0 exits are in hand.
    # Shared-exit counts then cover the tested subset (recorded via
    # providers_tested / early_stopped in the output).
    # JP strict tests the full enumerated pool (small; no early stop),
    # so the shared-exit rule also covers every JP provider.
    # v3.4: US uses raised shortlist intel limits (deep pool; still
    # inside the proxycheck free quota ~100/day shared with PH).
    pc_limit = PROXYCHECK_LIMIT_US if cc == "US" else PROXYCHECK_LIMIT
    ii_limit = IPINFO_LIMIT_US if cc == "US" else IPINFO_LIMIT
    for i in range(0, len(provs), BATCH_SIZE):
        batch = provs[i:i + BATCH_SIZE]
        results += test_providers_parallel(cc, batch)
        results = apply_shared_exit_rule(results)
        results = apply_proxycheck_shortlist(results, limit=pc_limit, cache=pc_cache, cc=cc)
        results = apply_ipinfo_shortlist(results, limit=ii_limit, cache=ii_cache, cc=cc)
        n0 = count_level0_exits(results)
        print(f"{cc}: tested {len(results)}/{len(provs)}, level0 exits {n0}")
        _write_checkpoint(cc, results, provs, early_stopped, t_start)
        if cc == "US":
            # US pool is deep: stop once enough strictly-qualified
            # exits are in hand (PH's level-0 early stop does not apply).
            nq = count_strict_qualified(cc, results)
            print(f"{cc}: strictly qualified exits {nq}")
            if nq >= STRICT_EARLY_STOP and len(results) < len(provs):
                early_stopped = True
                print(f"{cc}: early stop with {nq} strictly qualified exits")
                break
        elif not strict and n0 >= EARLY_STOP_LEVEL0 and len(results) < len(provs):
            early_stopped = True
            print(f"{cc}: early stop with {n0} level-0 exits")
            break
        # v3.5 wall-clock budget: with 800 enumerated providers the
        # 13s creation floor alone exceeds the 90-min workflow
        # timeout; stop testing in time to bind/report from the
        # partial sample instead of losing the round.
        if time.time() - t_start > SCREEN_TEST_BUDGET_S and len(results) < len(provs):
            time_budget_stopped = True
            print(f"{cc}: test budget {SCREEN_TEST_BUDGET_S}s reached at "
                  f"{len(results)}/{len(provs)} tested; proceeding to bind/report")
            break
    for r in results:
        if r.get("hard_ok"):
            r["rank"] = list(final_rank(r))
    _record_tested(tested, results)
    _save_tested(cc, tested)
    final = {"country": cc, "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "providers_tested": len(results), "providers_enumerated": len(provs),
             "tested_skipped": tested_skipped, "tested_total": len(tested),
             "early_stopped": early_stopped,
             "time_budget_stopped": time_budget_stopped,
             "elapsed_s": round(time.time() - t_start, 1),
             "candidates": results,
             "enumeration": dict(ENUM_STATS)}
    cands = sorted([r for r in results if r.get("hard_ok")], key=lambda r: r["rank"])
    final["status"] = "no_qualified_candidate"
    if strict:
        qualified = [r for r in cands if strict_qualified(cc, r)]
        final[f"strict_{cc.lower()}"] = {
            "criteria": f"ipinfo level 0 + fraud<={STRICT_FRAUD_MAX} + blacklists clean + {cc} residential carrier body ISP",
            "qualified": len(qualified),
            "previous": prev,
        }
        if cc in INTERIM_COUNTRIES:
            final["interim"] = {
                "criteria": f"ipinfo level 0 + fraud<={INTERIM_FRAUD_MAX} + blacklists clean + {cc} residential carrier body ISP (temporary, user 2026-12-11)",
                "qualified": count_interim_qualified(cc, results),
                "target_exit": INTERIM_TARGET_EXIT,
                "target_client_id": _prior_interim_target(cc),
            }
        bound = False
        for cand in qualified[:3]:
            if time.time() - t_start > SCREEN_BIND_DEADLINE_S:
                # v3.5: no time for another bind+retest cycle; fall
                # through to restore/closest reporting with the
                # partial sample instead of dying mid-bind.
                print(f"{cc}: bind deadline {SCREEN_BIND_DEADLINE_S}s reached; "
                      "skipping remaining bind attempts")
                final["bind_deadline_stopped"] = True
                break
            status, winner = bind_winner(cc, cand)
            # The bound exit itself must still be pristine; a bind that
            # lands on a different, non-pristine exit does not count.
            gaps = strict_gaps(cc, winner) if status in ("bound", "bound_unverified_scores") else ["bind failed"]
            if status in ("bound", "bound_unverified_scores") and gaps \
                    and _gaps_unverified_only(gaps) \
                    and winner.get("exit_ip") == cand.get("exit_ip"):
                # v3.11: qualified at test, same exit, retest gaps
                # are unverified intel only (429): keep bound.
                print(f"{cc} bind gaps unverified-only ({gaps}); keeping bound")
                gaps = []
            if status in ("bound", "bound_unverified_scores") and not gaps:
                winner.pop("proxy_client_id", None)
                winner["bound_tier"] = "strict"
                final["winner"] = winner
                final["status"] = status
                final["bound_tier"] = "strict"
                bound = True
                break
            if status in ("bound", "bound_unverified_scores"):
                print(f"{cc} bind not pristine ({gaps}); releasing and trying next")
                delete_proxy(winner.get("proxy_client_id"))
            final["winner"] = {k: v for k, v in winner.items() if k != "proxy_client_id"}
            final["status"] = status
        if not bound and cc in INTERIM_COUNTRIES and not may_replace(
                (prev or {}).get("bound_tier"), "interim",
                incumbent_alive=bool(prev)):
            # Borrow #1 anti-downgrade: strict incumbent alive on
            # record; interim candidate must not displace it.
            # Restore path below rebinds the incumbent instead.
            print(f"{cc}: anti-downgrade: strict incumbent kept, "
                  "interim candidates recorded only")
            final["downgrade_blocked"] = True
        elif not bound and cc in INTERIM_COUNTRIES:
            # v3.6 interim tier: no strict candidate, but the user
            # approved binding the best near-miss (level 0 +
            # fraud<=20 + blacklists clean + carrier body) while
            # the strict hunt continues via monitor. Priority
            # providers (target / previous winner) bind first.
            interim_pool = _interim_candidates(cc, cands, _prio_ids)
            final["interim"]["bind_pool"] = len(interim_pool)
            for cand in interim_pool[:3]:
                if time.time() - t_start > SCREEN_BIND_DEADLINE_S:
                    print(f"{cc}: bind deadline {SCREEN_BIND_DEADLINE_S}s reached; "
                          "skipping remaining interim bind attempts")
                    final["bind_deadline_stopped"] = True
                    break
                status, winner = bind_winner(cc, cand)
                gaps = interim_gaps(cc, winner) if status in ("bound", "bound_unverified_scores") else ["bind failed"]
                if status in ("bound", "bound_unverified_scores") and gaps \
                        and _gaps_unverified_only(gaps) \
                        and winner.get("exit_ip") == cand.get("exit_ip"):
                    print(f"{cc} interim bind gaps unverified-only ({gaps}); keeping bound")
                    gaps = []
                if status in ("bound", "bound_unverified_scores") and not gaps:
                    winner.pop("proxy_client_id", None)
                    winner["bound_tier"] = "interim"
                    final["winner"] = winner
                    final["status"] = status
                    final["bound_tier"] = "interim"
                    bound = True
                    break
                if status in ("bound", "bound_unverified_scores"):
                    print(f"{cc} interim bind not qualified ({gaps}); releasing and trying next")
                    delete_proxy(winner.get("proxy_client_id"))
                final["winner"] = {k: v for k, v in winner.items() if k != "proxy_client_id"}
                final["status"] = status
        if not bound:
            # No pristine candidate: report honestly, keep the current
            # exit (restore previous provider), list closest gaps.
            final["status"] = f"no_strict_{cc.lower()}_candidate"
            final["closest"] = _closest_entries(cc, results)
            restored = False
            if prev:
                restored, rec = _restore_previous(prev)
                final["restored_previous"] = restored
                final["restore"] = rec
                if restored:
                    final["winner"] = rec
                    final["bound_tier"] = prev.get("bound_tier")
            else:
                final["restored_previous"] = False
                final["restore"] = {"restore_error": "no previous winner recorded"}
            if not restored and cc in INTERIM_COUNTRIES:
                # v3.11 never-empty: no strict/interim bind and no
                # restorable previous -> bind best unverified-only
                # near-interim candidate instead of leaving the
                # account with zero nodes. Flagged/dirty excluded
                # by _fallback_candidates; tier recorded honestly.
                for cand in _fallback_candidates(cc, cands)[:3]:
                    status, winner = bind_winner(cc, cand)
                    if status in ("bound", "bound_unverified_scores") \
                            and not _positive_failure(cc, winner):
                        winner.pop("proxy_client_id", None)
                        winner["bound_tier"] = "interim"
                        final["winner"] = winner
                        final["status"] = "bound_unverified_scores"
                        final["bound_tier"] = "interim"
                        final["fallback_bound"] = True
                        bound = True
                        print(f"{cc}: fallback bound {winner.get('exit_ip')} "
                              "(unverified-only, never-empty)")
                        break
                    if status in ("bound", "bound_unverified_scores"):
                        delete_proxy(winner.get("proxy_client_id"))
    else:
        for cand in cands[:3]:
            status, winner = bind_winner(cc, cand)
            winner.pop("proxy_client_id", None)
            final["winner"] = winner
            final["status"] = status
            if status in ("bound", "bound_unverified_scores"):
                break
    if cc in INTERIM_COUNTRIES:
        # v3.8: this screen was a strict-upgrade search; stamp it
        # so monitor keeps a healthy interim exit (and its
        # credentials) untouched for the next 24h.
        final["last_upgrade_search_at"] = _now_iso()
    with open(f"results-{cc}.json", "w") as f:
        json.dump(final, f, ensure_ascii=False, indent=1)
    print("status:", final["status"])

def monitor(cc, now=None):
    # now (epoch) is injectable for offline gate tests; CLI omits it.
    now_epoch = time.time() if now is None else now
    proxies = list_proxies()
    status = {"country": cc, "checked_at": _iso_utc(now_epoch)}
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
        if _asn in EXCLUDE_ASNS or _datacenter_hit(_org):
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
    if ok and cc in STRICT_COUNTRIES:
        # v3.4 strict re-verification, v3.6 three-state for interim
        # countries (US), v3.8 24h gate: strict-qualified ->
        # healthy; interim-qualified -> healthy with proxy and
        # credentials untouched until an upgrade search is due
        # (>=24h since last_upgrade_search_at), then screen runs
        # (strict binds when found, otherwise the interim exit is
        # rebound/restored, so the interim binding is not lost);
        # below interim -> re-screen immediately. JP keeps the
        # legacy known-gaps no-churn rule.
        rec = {"hard_ok": True, "reasons": [], "exit_ip": uniq[0],
               "ip_api": detail.get("ip_api"),
               "scamalytics": detail.get("scamalytics"),
               "proxycheck": detail.get("proxycheck"),
               "ipinfo": detail.get("ipinfo")}
        prior = _load_prior(cc)
        action, gaps, tier = _strict_monitor_decision(cc, rec, prior, now=now_epoch)
        detail["strict_gaps"] = gaps
        detail["bound_tier"] = tier
        detail["monitor_action"] = action
        detail["interim_upgrade_search"] = (action == "search_upgrade")
        if tier == "interim":
            last_ts, last_iso, source = _last_upgrade_search(prior, now_epoch)
            detail["upgrade_search_interval_s"] = UPGRADE_SEARCH_MIN_INTERVAL_S
            if last_iso:
                detail["last_upgrade_search_at"] = last_iso
                detail["last_upgrade_search_source"] = source
                detail["next_upgrade_search_at"] = _iso_utc(
                    last_ts + UPGRADE_SEARCH_MIN_INTERVAL_S)
        if action == "search_upgrade":
            ok = False
        elif action == "rescreen":
            ok = False; detail["dirty"] = True
            detail["strict_failed"] = True
    status.update(detail)
    if ok:
        status["status"] = "healthy"; status["exit_ip"] = uniq[0]
        # v3.3: preserve the screen winner record. Overwriting it
        # would erase the locked provider id a later JP screen needs
        # to restore the current exit (and the sync comparison base).
        prior = _load_prior(cc)
        for k in ("winner", "enumeration", f"strict_{cc.lower()}", "candidates",
                  "closest", "providers_tested", "providers_enumerated",
                  "early_stopped", "time_budget_stopped",
                  "restored_previous", "restore", "interim", "bound_tier",
                  "last_upgrade_search_at"):
            if k in prior:
                status[k] = prior[k]
        if detail.get("bound_tier"):
            status["bound_tier"] = detail["bound_tier"]
        if detail.get("last_upgrade_search_at"):
            # v3.8: the effective (possibly checked_at-seeded,
            # normalized) gate timestamp wins over any raw prior
            # value, and survives every healthy write unchanged so
            # the 24h clock is never reset by monitor itself.
            status["last_upgrade_search_at"] = detail["last_upgrade_search_at"]
        w = prior.get("winner") or {}
        if w.get("client_id"):
            status["client_id"] = w["client_id"]
        status["preserved_winner"] = bool(w)
        with open(f"results-{cc}.json", "w") as f: json.dump(status, f, ensure_ascii=False, indent=1)
        print(json.dumps(status)[:400])
    else:
        status["status"] = "failed_rescreen"; print(json.dumps(status)[:400])
        # v3.11: do NOT delete here. screen() must see the bound
        # proxy to identify/restore the incumbent (prev-unknown
        # abort guard, stale-prev guard); it clears leftovers
        # itself after prev is captured. Deleting first made
        # monitor-triggered screens look unbound and the recent
        # incumbent record was dropped as stale (2026-12-23 US).
        screen(cc)

def probe(cc):
    """Non-destructive pool check (v3.3): enumerate providers only.

    Creates no proxies and deletes nothing, so the locked bound
    proxy is untouched. Compares the enumerated provider set with
    the set recorded by the last screen (enumeration.client_ids,
    falling back to the prior tested/winner/closest ids). A night
    run uses this first: only when new provider ids appear is a
    destructive screen (which rebuilds the bound proxy and changes
    the subscription credential) worth running."""
    provs = enumerate_providers(cc)
    cur = sorted(p["client_id"] for p in provs if p.get("client_id"))
    prior = _load_prior(cc)
    prior_ids = set((prior.get("enumeration") or {}).get("client_ids") or [])
    if not prior_ids:
        for r in (prior.get("candidates") or []):
            if r.get("client_id"):
                prior_ids.add(r["client_id"])
        for r in (prior.get("closest") or []):
            if r.get("client_id"):
                prior_ids.add(r["client_id"])
        w = prior.get("winner") or {}
        if w.get("client_id"):
            prior_ids.add(w["client_id"])
    new = sorted(set(cur) - prior_ids)
    gone = sorted(prior_ids - set(cur))
    out = {"country": cc,
           "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "status": "new_providers" if new else "pool_unchanged",
           "enumerated": len(cur), "prior_known": len(prior_ids),
           "new_client_ids": new, "gone_client_ids": gone,
           "enumeration": dict(ENUM_STATS)}
    with open(f"probe-{cc}.json", "w") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print(json.dumps({k: out[k] for k in
          ("country", "status", "enumerated", "prior_known")})[:400])
    return out


def clash():
    """Build combined Clash subscription (all countries in one file).
    v3.10-jp3 (2026-12-22): PH + JP + US (JP back on account 3)."""
    labels = {"PH": "UR-PH", "JP": "UR-JP", "US": "UR-US"}
    nodes = []
    for cc in ("PH", "JP", "US"):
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
    text = build_clash_text(nodes)
    ok, why = validate_clash_text(text, [n[0] for n in nodes])
    if not ok:
        # Borrow #2 fail-closed publish gate: never publish a
        # subscription whose account group leaks to DIRECT or a
        # non-residential member; keep the previous file.
        print(f"clash publish refused ({why}); keeping previous ur-clash.yaml")
        raise SystemExit(2)
    with open("ur-clash.yaml", "w") as f:
        f.write(text)
    print(f"ur-clash.yaml nodes: {len(nodes)}")

def build_clash_text(nodes):
    """Pure subscription builder (offline-testable). Account group
    UR-账号 is fail-closed: members are residential nodes with
    REJECT as final fallback; empty group is REJECT only."""
    lines = ["proxies:"]
    for label, host, port, token in nodes:
        server = f"{token}.{host}" if token else host
        lines.append(f'  - name: "{label}"')
        lines.append("    type: http")
        lines.append(f"    server: {server}")
        lines.append(f"    port: {port}")
        lines.append("    tls: true")
    lines += ["", "proxy-groups:",
              '  - name: "UR-住宅"', "    type: select", "    proxies:"]
    for label, _, _, _ in nodes:
        lines.append(f'      - "{label}"')
    if not nodes:
        lines.append('      - "REJECT"')
    lines += ['  - name: "UR-账号"', "    type: fallback",
              "    url: https://www.gstatic.com/generate_204",
              "    interval: 300", "    proxies:"]
    for label, _, _, _ in nodes:
        lines.append(f'      - "{label}"')
    lines.append('      - "REJECT"')
    lines += ["", "rules:", "  - MATCH,UR-住宅"]
    return "\n".join(lines) + "\n"

def validate_clash_text(text, node_labels):
    """Publish gate: account group members subset of residential
    nodes + REJECT, REJECT present as last member, no DIRECT
    anywhere in groups. Returns (ok, reason)."""
    if "DIRECT" in text:
        return False, "DIRECT member present"
    allowed = set(node_labels) | {"REJECT"}
    in_account = False
    members = []
    for line in text.splitlines():
        if 'name: "UR-账号"' in line:
            in_account = True
            continue
        if in_account:
            stripped = line.strip()
            if stripped.startswith("- "):
                members.append(stripped[2:].strip().strip('"'))
            elif stripped and not line.startswith(" "):
                break
    if not members:
        return False, "account group empty"
    bad = [m for m in members if m not in allowed]
    if bad:
        return False, f"non-residential account members {bad}"
    if members[-1] != "REJECT":
        return False, "account group fallback is not REJECT"
    return True, ""

if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "clash":
        clash()
    elif mode == "bind":
        cc = sys.argv[2].upper()
        client_id = sys.argv[3] if len(sys.argv) > 3 else "auto"
        if cc not in COUNTRIES:
            sys.exit(f"usage: ur_actions.py bind <{'|'.join(COUNTRIES)}> <client_id|auto>")
        if not bind_provider(cc, client_id):
            # v3.7 fallback: named provider gone/unqualified -> full
            # screen (tested memory skips known farms) for the best
            # current interim/strict candidate.
            print(f"{cc}: bind failed; falling back to screen")
            screen(cc)
    else:
        cc = sys.argv[2].upper()
        if mode not in ("screen", "monitor", "probe") or cc not in COUNTRIES:
            sys.exit(f"usage: ur_actions.py screen|monitor|probe|bind <{'|'.join(COUNTRIES)}> | clash")
        {"screen": screen, "monitor": monitor, "probe": probe}[mode](cc)
