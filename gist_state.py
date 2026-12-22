#!/usr/bin/env python3
"""v3.9 (2026-12-18): persist UR state in the Secret Gist, not the repo.

The ur-screen repo goes public to escape the private-repo Actions
minute quota, so nothing credential-bearing may be committed to it:
ur-clash.yaml carries live node credentials (token in the server
subdomain) and results-*/tested-*/probe-* carry exit IPs and
provider client_ids. All of those now live as extra files in the
same Secret Gist that already serves the subscription (link
unchanged; anyone holding the subscription link could already use
the nodes, so state beside it adds no new exposure).

Usage (env GIST_TOKEN, GIST_ID):
  gist_state.py fetch   gist state files -> workspace (missing files
                        are skipped; repo copies, if any, remain as
                        a one-time seed for the transition run)
  gist_state.py push    workspace state files -> gist (only files
                        that exist locally are sent)

File contents are never printed; only file names and byte counts.
"""
import json
import os
import sys
import urllib.request

STATE_FILES = [
    "ur-clash.yaml",
    "results-PH.json",
    "results-US.json",
    "results-JP.json",
    "tested-US.json",
    "tested-JP.json",
    "probe-PH.json",
    "probe-US.json",
    "probe-JP.json",
]


def _req(method, data=None):
    url = "https://api.github.com/gists/" + os.environ["GIST_ID"]
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + os.environ["GIST_TOKEN"],
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status, json.loads(r.read().decode())


def fetch():
    _, gist = _req("GET")
    files = gist.get("files") or {}
    got = []
    for name in STATE_FILES:
        entry = files.get(name)
        if not entry:
            continue
        content = entry.get("content")
        # v3.11: Gist API truncates large file contents (>1MB,
        # results-US.json with hundreds of candidates) and flags
        # truncated=true; writing the truncated JSON erases the
        # winner record (_load_prior -> {}). Always refetch raw.
        if (content is None or entry.get("truncated")) and entry.get("raw_url"):
            with urllib.request.urlopen(entry["raw_url"], timeout=30) as r:
                content = r.read().decode()
        if not content:
            continue
        with open(name, "w") as f:
            f.write(content)
        got.append(f"{name}({len(content)}B)")
    print("gist state fetched:", ", ".join(got) if got else "(none, repo seed kept)")


def push():
    files = {}
    for name in STATE_FILES:
        if os.path.isfile(name):
            with open(name) as f:
                content = f.read()
            if content.strip():
                files[name] = {"content": content}
    if not files:
        print("gist state push: nothing to push")
        return
    body = json.dumps({"files": files}).encode()
    status, _ = _req("PATCH", data=body)
    print("gist updated:", status, "files:", ", ".join(sorted(files)))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "fetch":
        fetch()
    elif mode == "push":
        push()
    else:
        sys.exit("usage: gist_state.py fetch|push")
