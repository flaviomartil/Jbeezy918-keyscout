"""Check every link in catalog.json; write link_report.json + print summary. Read-only on the catalog."""
import json, time, sys, concurrent.futures as cf, urllib.request, urllib.error, ssl
import os as _os; _D = _os.path.dirname(_os.path.abspath(__file__)); CAT = _os.path.join(_D, "catalog.json"); OUT = _os.path.join(_D, "link_report.json")
FIELDS = ("key_url", "signup_url", "pricing_url", "docs_url")
UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/130 Safari/537.36"}
ctx = ssl.create_default_context()
def check(url):
    for method in ("HEAD", "GET"):
        try:
            r = urllib.request.urlopen(urllib.request.Request(url, headers=UA, method=method), timeout=15, context=ctx)
            return r.status, r.geturl()
        except urllib.error.HTTPError as e:
            if method == "HEAD" and e.code in (403, 405, 400, 404, 429, 501): continue
            return e.code, url
        except Exception as e:
            if method == "HEAD": continue
            return f"ERR {type(e).__name__}", url
def main():
    d = json.load(open(CAT)); items = d if isinstance(d, list) else d.get("apis", list(d.values()))
    jobs = {}
    for it in items:
        if not isinstance(it, dict): continue
        for f in FIELDS:
            u = it.get(f)
            if isinstance(u, str) and u.startswith("http"): jobs.setdefault(u, []).append((it.get("name"), f))
    t0 = time.time(); res = {}; n = len(jobs)
    print(f"Checking {n} unique links from {len(items)} APIs...", flush=True)
    with cf.ThreadPoolExecutor(32) as ex:
        futs = {ex.submit(check, u): u for u in jobs}
        for i, fu in enumerate(cf.as_completed(futs), 1):
            res[futs[fu]] = fu.result()
            if i % 250 == 0 or i == n: print(f"  [{int(time.time()-t0)}s] {i}/{n}", flush=True)
    bad = {u: {"status": str(s), "used_by": jobs[u]} for u, (s, _) in res.items()
           if not (isinstance(s, int) and s < 400) and s not in (401, 403, 429)}
    blocked = sum(1 for s, _ in res.values() if s in (401, 403, 429))
    json.dump({"checked": n, "dead": len(bad), "blocked_by_site": blocked, "dead_links": bad}, open(OUT, "w"), indent=1)
    apis_hit = {nm for v in bad.values() for nm, _ in v["used_by"]}
    print(f"DONE {int(time.time()-t0)}s: {n} links, {len(bad)} dead ({100*len(bad)/max(n,1):.1f}%), "
          f"{blocked} blocked bots (likely fine), {len(apis_hit)} APIs affected. Report: {OUT}")
if __name__ == "__main__": main()
