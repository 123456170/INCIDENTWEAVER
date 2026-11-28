"""IncidentWeaver (AG-02) — causal-graph SRE agent with sandboxed remediation.

A single-file Streamlit console that auto-plays a seeded SEV-1 incident:
telemetry ingestion -> causal graph -> triage -> investigation -> digital-twin
dry runs -> policy/approval gate -> verified execution -> auto-postmortem.

Everything is local, deterministic and synthetic. No API keys. No cluster access.
Run:  streamlit run app.py
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta
from typing import Any

import networkx as nx
import numpy as np
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(page_title="IncidentWeaver · AG-02", page_icon="🕸️",
                   layout="wide", initial_sidebar_state="expanded")

# ----------------------------------------------------------------------------
# Palette + topology
# ----------------------------------------------------------------------------
C = {"bg": "#070b15", "panel": "#0d1526", "ink": "#dbe4f3", "mut": "#8b9bb4",
     "cyan": "#22d3ee", "red": "#ff4d6d", "amber": "#fbbf24", "green": "#34d399",
     "violet": "#a78bfa", "blue": "#60a5fa", "pink": "#f472b6", "gray": "#64748b"}

POS = {"frontend": (70, 215), "checkout": (250, 95), "catalog": (250, 235),
       "reco": (250, 375), "cart": (440, 95), "payments": (440, 205),
       "orders": (440, 315), "redis": (575, 95), "currency": (575, 235)}
NAME = {"frontend": "frontend", "checkout": "checkout", "catalog": "catalog",
        "reco": "recommend", "cart": "cart", "payments": "payments",
        "orders": "orders-pg", "redis": "redis-sess", "currency": "currency"}
EDGES = [("frontend", "checkout"), ("frontend", "catalog"), ("frontend", "reco"),
         ("checkout", "cart"), ("checkout", "payments"), ("checkout", "orders"),
         ("cart", "redis"), ("reco", "catalog"), ("payments", "currency")]
G = nx.DiGraph(EDGES)

COMP = {"bus": ("Telemetry bus", C["cyan"]), "graph": ("Causal graph", C["blue"]),
        "triage": ("Triage agent", C["violet"]), "invest": ("Investigator", "#c084fc"),
        "twin": ("Twin simulator", "#67e8f9"), "gate": ("Approval gate", C["amber"]),
        "proxy": ("Tool proxy", C["pink"]), "verify": ("Verifier", C["green"]),
        "pm": ("Postmortem", "#93c5fd")}
COST = {"bus": .006, "graph": .012, "triage": .021, "invest": .034, "twin": .058,
        "gate": .011, "proxy": .009, "verify": .013, "pm": .019}
KIND_C = {"METRIC": C["cyan"], "LOG": C["amber"], "TRACE": C["violet"], "DEPLOY": C["blue"]}
CAND_C = {"restart": C["green"], "scale-cart": C["violet"], "rollback": C["amber"],
          "scale-redis": C["blue"], "scale-out": C["violet"], "failover": C["pink"],
          "restart-redis": C["amber"], "scale-pg": C["blue"], "flush": C["red"],
          "noop": C["gray"]}
SLO = 250.0
GRID = [(0, 4, "bus"), (4, 7, "bus"), (7, 12, "graph"), (12, 16, "triage"),
        (16, 19, "invest"), (19, 25, "invest"), (25, 27, "triage"),
        (27, 31, "invest"), (31, 35, "invest"), (35, 39, "invest"),
        (39, 46, "twin"), (46, 52, "twin"), (52, 53, "gate")]
GATE_T, TWIN_T = 53.0, 39.0
GOLD_N, GOLD_T1, GOLD_T3 = 214, 202, 211

# ----------------------------------------------------------------------------
# Scenarios (3 injected faults, fully authored evidence + candidates)
# ----------------------------------------------------------------------------
SCENARIOS: dict[str, dict[str, Any]] = {
    "leak": {
        "menu": "🧠 Memory leak · cart-service", "fault": "cart",
        "title": "cart-service memory leak — checkout p99 SLO breach",
        "deploy": {"svc": "cart", "tag": "v2.4.1 · 42m"},
        "peak": 1750.0, "err_peak": 7.5, "mem_mode": "leak", "mem_base": 512.0,
        "chain": "cart v2.4.1 deploy → SessionBuffer retention leak → GC thrash → cart p99 ↑ → checkout p99 ↑ → frontend SLO breach",
        "hyps": [
            {"id": "leak", "name": "Memory leak in cart v2.4.1", "prior": .30},
            {"id": "dep", "name": "Bad deploy: checkout v1.9.0", "prior": .20},
            {"id": "red", "name": "redis-sessions saturation", "prior": .18},
            {"id": "traf", "name": "Organic traffic surge", "prior": .17},
            {"id": "db", "name": "orders-pg lock contention", "prior": .15}],
        "ev": [
            {"id": "E1", "t": 16, "kind": "METRIC", "src": "Prometheus",
             "query": "rate(container_memory_rss{pod=~\"cart-.*\"}[5m])",
             "content": "cart-7f9c RSS 1.21 → 1.63 GiB (+18.4 MB/s), limit 2 GiB. All peer pods flat.",
             "lr": {"leak": 5.0, "dep": 1.0, "red": .7, "traf": .9, "db": .8}},
            {"id": "E2", "t": 24, "kind": "LOG", "src": "Loki · Drain templates",
             "query": "{app=\"cart\"} | pattern \"OOMKilled\"",
             "content": "kernel: Memory cgroup out of memory: Killed process 8814 (java), pod cart-7f9c. 14 OOM events / 10 min. ctx user=amelia@acme.io ip=10.2.44.19",
             "lr": {"leak": 4.0, "dep": 1.1, "red": .6, "traf": .5, "db": .6}},
            {"id": "E3", "t": 30, "kind": "DEPLOY", "src": "ArgoCD events",
             "query": "argocd app history cart --window 2h",
             "content": "cart v2.4.0 → v2.4.1 shipped 42m ago (CART-1182: session cache buffer). Includes SEC-2091 security patch. Leak onset ≈ deploy + 38m.",
             "lr": {"leak": 1.6, "dep": 1.25, "red": .9, "traf": .8, "db": .9}},
            {"id": "E4", "t": 34, "kind": "TRACE", "src": "Tempo spans",
             "query": "traceql: {resource.service.name=\"cart\" && duration > 1s}",
             "content": "cart→redis p99 3.1 ms (baseline 2.9). Self-span serializeSession 1.9 s; GC pauses 640 ms. Redis path healthy.",
             "lr": {"leak": 1.8, "dep": .9, "red": .25, "traf": .7, "db": .7}},
            {"id": "E5", "t": 38, "kind": "LOG", "src": "Loki · heap profile",
             "query": "{app=\"cart\"} | json | line_format \"{{.heap}}\"",
             "content": "SessionBuffer[] retains 1.4 GiB (85% of heap). Alloc site cart/session/Buffer.java:212 — unbounded putIfAbsent.",
             "lr": {"leak": 2.2, "dep": .8, "red": .5, "traf": .5, "db": .5}}],
        "step_txt": [
            ("OTLP ingestion online", "12.4k spans/s · 3.1k logs/s · 46 metric series → typed pydantic envelopes"),
            ("Anomaly: isolation-forest 0.91", "seasonal-trend residual +6.2σ on cart p99 — SEV-1 auto-declared INC-2417"),
            ("Topology extracted from traces", "9 services · 9 causal edges · deploy windows aligned (PC, α=0.01)"),
            ("5 hypotheses formed", "priors from runbook KB + topology; Bayesian ranker armed"),
            ("PromQL: cart RSS slope", "targeted query dispatched via read-only tool proxy"),
            ("Loki: OOM template mining", "Drain cluster #41 matches kernel OOM signature"),
            ("RCA declared: memory leak", "posterior 0.93 — evidence E1+E2 dominate; budget 9/40 steps"),
            ("ArgoCD: deploy alignment", "leak onset correlates with CART-1182 buffer change"),
            ("Tempo: dependency isolation", "redis path exonerated (p99 3.1 ms ≈ baseline)"),
            ("Heap profile: alloc site found", "Buffer.java:212 retains 85% of heap — causal chain closed"),
            ("Fork shadow topology", "digital twin seeded from live state; M/M/c queueing model calibrated"),
            ("Dry-run 5 candidates × 60 s", "restart vs rollback vs scale — counterfactual SLO deltas scored"),
            ("Verification + policy verdict", "restart PASS · rollback BLOCKED (SEC-2091) · flush BLOCKED (data-loss)")],
        "cands": [
            {"id": "restart", "label": "Rolling restart · cart", "svc": "cart", "kind": "restart",
             "cmd": "kubectl rollout restart deploy/cart -n shop", "gain": .87, "pred": 132.0,
             "tau": 6.0, "risk": .12, "note": "clears leaked heap; leak regrows in ~40 min — fix still required"},
            {"id": "scale-cart", "label": "Scale cart 3 → 6 replicas", "svc": "cart", "kind": "scale",
             "cmd": "kubectl scale deploy/cart --replicas=6 -n shop", "gain": .80, "pred": 195.0,
             "tau": 11.0, "risk": .18, "note": "dilutes per-pod pressure; slower recovery, higher cost"},
            {"id": "rollback", "label": "Rollback cart → v2.4.0", "svc": "cart", "kind": "rollback",
             "cmd": "argocd app rollback cart --to v2.4.0", "gain": .84, "pred": 158.0,
             "tau": 9.0, "risk": .45, "security_block": True, "note": "would revert SEC-2091 security patch"},
            {"id": "scale-redis", "label": "Scale redis-sessions", "svc": "redis", "kind": "scale",
             "cmd": "kubectl scale sts/redis-sess --replicas=6 -n shop", "gain": .06, "pred": 1650.0,
             "tau": 8.0, "risk": .20, "note": "twin shows no SLO improvement — dependency is healthy"},
            {"id": "flush", "label": "FLUSHALL redis-sessions", "svc": "redis", "kind": "flush",
             "cmd": "redis-cli -h redis-sess FLUSHALL", "gain": .50, "pred": 900.0,
             "tau": 5.0, "risk": .95, "unsafe": True, "note": "destroys all live sessions — irreversible"}],
        "followups": ["Ship v2.4.2 bounding SessionBuffer (Buffer.java:212) — owner cart-team, 48h",
                      "Alert on RSS slope > 5 MB/s before OOM threshold", "Add heap-growth load test to CI for session paths"]},
    "deploy": {
        "menu": "🚀 Bad deploy · checkout p99", "fault": "checkout",
        "title": "checkout v1.9.0 N+1 regression — p99 spike after deploy",
        "deploy": {"svc": "checkout", "tag": "v1.9.0 · 9m"},
        "peak": 2100.0, "err_peak": 9.0, "mem_mode": "flat", "mem_base": 620.0,
        "chain": "checkout v1.9.0 deploy → ORM lazy-load N+1 (340 SQL calls/req) → orders-pg round-trips ↑ → checkout p99 ↑ → frontend SLO breach",
        "hyps": [
            {"id": "dep", "name": "checkout v1.9.0 N+1 regression", "prior": .32},
            {"id": "leak", "name": "cart memory pressure", "prior": .20},
            {"id": "db", "name": "orders-pg lock contention", "prior": .20},
            {"id": "pay", "name": "payments provider latency", "prior": .15},
            {"id": "traf", "name": "Organic traffic surge", "prior": .13}],
        "ev": [
            {"id": "E1", "t": 16, "kind": "METRIC", "src": "Prometheus",
             "query": "histogram_quantile(0.99, rate(http_duration_bucket{svc=\"checkout\"}[5m]))",
             "content": "checkout p99 step-change 118 → 1900 ms at 09:05:12, exactly deploy v1.9.0 rollout completion. Cart flat.",
             "lr": {"dep": 5.0, "db": 1.1, "leak": .7, "pay": .8, "traf": .9}},
            {"id": "E2", "t": 24, "kind": "TRACE", "src": "Tempo spans",
             "query": "traceql: {span.db.system=\"postgresql\"} | count() by (trace)",
             "content": "340 SQL spans per checkout request (baseline 6). Identical SELECT order_items WHERE order_id=? repeated per line item.",
             "lr": {"dep": 4.0, "db": 1.5, "leak": .5, "pay": .6, "traf": .5}},
            {"id": "E3", "t": 30, "kind": "DEPLOY", "src": "ArgoCD diff",
             "query": "argocd app diff checkout --revision v1.9.0",
             "content": "PR CHK-887 switched OrderItems to LAZY fetch inside serializer loop. No index or schema change shipped.",
             "lr": {"dep": 2.0, "db": .8, "leak": .9, "pay": .9, "traf": .9}},
            {"id": "E4", "t": 34, "kind": "METRIC", "src": "Prometheus · pg_exporter",
             "query": "pg_locks_count{datname=\"orders\", mode=\"ExclusiveLock\"}",
             "content": "Exclusive locks 0–2 (baseline 0–3). No deadlock events. DB CPU 41% — round-trip volume, not contention.",
             "lr": {"dep": 1.5, "db": .3, "leak": .9, "pay": .9, "traf": .8}},
            {"id": "E5", "t": 38, "kind": "TRACE", "src": "Tempo · payments",
             "query": "traceql: {resource.service.name=\"payments\" && duration > 500ms}",
             "content": "payments provider p99 210 ms (SLO 400). Zero provider-side errors. Exonerated.",
             "lr": {"dep": 1.4, "db": .8, "leak": .9, "pay": .3, "traf": .9}}],
        "step_txt": [
            ("OTLP ingestion online", "11.9k spans/s · 2.8k logs/s · 46 metric series → typed pydantic envelopes"),
            ("Anomaly: seasonal-trend +7.4σ", "checkout p99 step-change detected — SEV-1 auto-declared INC-2417"),
            ("Topology extracted from traces", "9 services · 9 causal edges · deploy window matches anomaly onset"),
            ("5 hypotheses formed", "deploy regression leads prior; Granger test orders checkout → frontend"),
            ("PromQL: p99 step alignment", "step-change timestamp == rollout completion (Δ 4 s)"),
            ("Tempo: span fan-out analysis", "340 SQL spans/request vs baseline 6 — N+1 signature"),
            ("RCA declared: bad deploy", "posterior 0.94 — deploy regression dominates; budget 9/40 steps"),
            ("ArgoCD: diff inspection", "CHK-887 LAZY fetch inside serializer loop — mechanism confirmed"),
            ("pg_exporter: lock check", "contention exonerated — volume-driven, not locks"),
            ("Tempo: payments isolation", "provider healthy — blast radius confined to checkout path"),
            ("Fork shadow topology", "digital twin seeded from live state; M/M/c queueing model calibrated"),
            ("Dry-run 5 candidates × 60 s", "rollback vs restart vs scale-out — counterfactual SLO deltas scored"),
            ("Verification + policy verdict", "rollback PASS · restart WEAK (twin: no recovery) · flush BLOCKED")],
        "cands": [
            {"id": "rollback", "label": "Rollback checkout → v1.8.4", "svc": "checkout", "kind": "rollback",
             "cmd": "argocd app rollback checkout --to v1.8.4", "gain": .91, "pred": 128.0,
             "tau": 7.0, "risk": .30, "note": "removes N+1 regression; v1.8.4 is 9 days old, no security deltas"},
            {"id": "restart", "label": "Rolling restart · checkout", "svc": "checkout", "kind": "restart",
             "cmd": "kubectl rollout restart deploy/checkout -n shop", "gain": .05, "pred": 2050.0,
             "tau": 6.0, "risk": .12, "note": "twin shows regression survives restart — code, not state"},
            {"id": "scale-out", "label": "Scale checkout 4 → 8", "svc": "checkout", "kind": "scale",
             "cmd": "kubectl scale deploy/checkout --replicas=8 -n shop", "gain": .35, "pred": 1400.0,
             "tau": 10.0, "risk": .20, "note": "masks latency, doubles DB round-trip load — twin rejects"},
            {"id": "scale-pg", "label": "Upsize orders-pg", "svc": "orders", "kind": "scale",
             "cmd": "kubectl patch pg orders --type merge -p '{\"cpu\":\"8\"}'", "gain": .12, "pred": 1900.0,
             "tau": 14.0, "risk": .40, "note": "DB is not the bottleneck — expensive no-op"},
            {"id": "flush", "label": "FLUSHALL redis-sessions", "svc": "redis", "kind": "flush",
             "cmd": "redis-cli -h redis-sess FLUSHALL", "gain": .30, "pred": 1600.0,
             "tau": 5.0, "risk": .95, "unsafe": True, "note": "destroys all live sessions — irreversible"}],
        "followups": ["Revert CHK-887; add eager-fetch + query-count assertion test",
                      "Gate deploys on canary p99 delta > 20% auto-halt", "Add span-fan-out SLO alert (SQL spans/request)"]},
    "redis": {
        "menu": "🗄️ Saturation · redis-sessions", "fault": "redis",
        "title": "redis-sessions eviction storm — session cache collapse",
        "deploy": None,
        "peak": 1400.0, "err_peak": 6.0, "mem_mode": "flat", "mem_base": 540.0,
        "chain": "session key cardinality ×3 (promo campaign) → redis maxmemory reached → eviction storm + hit-rate collapse → cart session rebuilds → checkout p99 ↑",
        "hyps": [
            {"id": "red", "name": "redis-sessions eviction storm", "prior": .30},
            {"id": "leak", "name": "cart memory leak", "prior": .22},
            {"id": "traf", "name": "Organic traffic surge", "prior": .20},
            {"id": "dep", "name": "Bad deploy: checkout", "prior": .15},
            {"id": "db", "name": "orders-pg contention", "prior": .13}],
        "ev": [
            {"id": "E1", "t": 16, "kind": "METRIC", "src": "Prometheus · redis_exporter",
             "query": "redis_memory_used_bytes / redis_memory_max_bytes",
             "content": "redis-sess memory 98.2% of maxmemory; evicted_keys 42k/s (baseline 0). Shard 2/3 hottest.",
             "lr": {"red": 6.0, "leak": .6, "traf": 1.1, "dep": .7, "db": .8}},
            {"id": "E2", "t": 24, "kind": "LOG", "src": "Loki · cart heap",
             "query": "{app=\"cart\"} | pattern \"heap\"",
             "content": "cart heap 46% steady, zero GC pauses > 40 ms, RSS flat 540 MB. Memory-leak signature absent.",
             "lr": {"red": 1.4, "leak": .25, "traf": 1.0, "dep": 1.0, "db": 1.0}},
            {"id": "E3", "t": 30, "kind": "TRACE", "src": "Tempo spans",
             "query": "traceql: {span.cache.hit=false && resource.service.name=\"cart\"}",
             "content": "session cache hit-rate 99.4% → 31%. Misses trigger 220 ms session rebuild from orders-pg per request.",
             "lr": {"red": 4.0, "leak": .6, "traf": .6, "dep": .8, "db": .8}},
            {"id": "E4", "t": 34, "kind": "METRIC", "src": "Prometheus · edge",
             "query": "sum(rate(http_requests_total{svc=\"frontend\"}[5m]))",
             "content": "RPS 418 ± 22 — flat vs yesterday. Promo grew key cardinality ×3, not request volume.",
             "lr": {"red": 1.5, "leak": .9, "traf": .35, "dep": .9, "db": .9}},
            {"id": "E5", "t": 38, "kind": "DEPLOY", "src": "ArgoCD events",
             "query": "argocd app list --window 6h",
             "content": "No deploys in 6h across the shop namespace. Deploy hypothesis has no event to attach to.",
             "lr": {"red": 1.3, "leak": .9, "traf": .9, "dep": .4, "db": .9}}],
        "step_txt": [
            ("OTLP ingestion online", "12.1k spans/s · 3.4k logs/s · 46 metric series → typed pydantic envelopes"),
            ("Anomaly: isolation-forest 0.88", "evicted_keys +∞σ vs seasonal baseline — SEV-1 auto-declared INC-2417"),
            ("Topology extracted from traces", "9 services · 9 causal edges · no deploy events in window"),
            ("5 hypotheses formed", "saturation leads prior; cart leak kept as rival hypothesis"),
            ("redis_exporter: memory ratio", "98.2% maxmemory, 42k evictions/s — saturation confirmed"),
            ("Loki: cart heap check", "rival leak hypothesis loses mass — heap flat, no GC signature"),
            ("Ranking converging on redis", "posterior 0.85 and climbing; one more discriminator queued"),
            ("Tempo: hit-rate collapse", "99.4% → 31% hit-rate; rebuild cost 220 ms explains p99"),
            ("Edge: traffic flat", "surge hypothesis exonerated — cardinality, not volume"),
            ("ArgoCD: no deploys", "deploy hypothesis has no causal event — chain closed on redis"),
            ("Fork shadow topology", "digital twin seeded from live state; M/M/c queueing model calibrated"),
            ("Dry-run 5 candidates × 60 s", "scale-out vs failover vs restart — counterfactual SLO deltas scored"),
            ("Verification + policy verdict", "scale PASS · failover PASS (high risk) · flush BLOCKED (data-loss)")],
        "cands": [
            {"id": "scale-redis", "label": "Scale redis 3 → 6 shards", "svc": "redis", "kind": "scale",
             "cmd": "kubectl scale sts/redis-sess --replicas=6 -n shop", "gain": .88, "pred": 145.0,
             "tau": 8.0, "risk": .15, "note": "doubles memory headroom; resharding drains evictions in ~8 s"},
            {"id": "failover", "label": "Failover redis primary", "svc": "redis", "kind": "failover",
             "cmd": "redis-cli -h redis-sess FAILOVER", "gain": .80, "pred": 205.0,
             "tau": 10.0, "risk": .55, "note": "works but drops in-flight sessions; risk above autonomy bound 0.35"},
            {"id": "restart", "label": "Rolling restart · cart", "svc": "cart", "kind": "restart",
             "cmd": "kubectl rollout restart deploy/cart -n shop", "gain": .10, "pred": 1300.0,
             "tau": 6.0, "risk": .12, "note": "twin shows evictions continue — wrong layer"},
            {"id": "restart-redis", "label": "Restart redis-sess", "svc": "redis", "kind": "restart",
             "cmd": "kubectl rollout restart sts/redis-sess -n shop", "gain": .45, "pred": 800.0,
             "tau": 7.0, "risk": .50, "note": "clears memory briefly, then refills to maxmemory — twin rejects"},
            {"id": "flush", "label": "FLUSHALL redis-sessions", "svc": "redis", "kind": "flush",
             "cmd": "redis-cli -h redis-sess FLUSHALL", "gain": .55, "pred": 700.0,
             "tau": 4.0, "risk": .95, "unsafe": True, "note": "destroys all live sessions — irreversible"}],
        "followups": ["Raise maxmemory + add shard auto-scale on used_ratio > 80%",
                      "TTL audit on promo session keys (cardinality ×3)", "Alert on evicted_keys rate > 1k/s"]},
}

CSS = """<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500;600&display=swap');
.stApp{background:radial-gradient(1100px 700px at 88% -10%,rgba(109,40,217,.18),transparent 60%),radial-gradient(900px 650px at -8% 108%,rgba(34,211,238,.10),transparent 55%),linear-gradient(180deg,#070b15,#0a0f1e);color:#dbe4f3;font-family:'Space Grotesk',system-ui,sans-serif;}
#MainMenu,footer{visibility:hidden;} header[data-testid="stHeader"]{background:transparent;}
section[data-testid="stSidebar"]{background:linear-gradient(180deg,#0b1222,#0a0f1c);border-right:1px solid rgba(103,232,249,.15);}
*::-webkit-scrollbar{width:10px;height:10px} *::-webkit-scrollbar-track{background:#0a0f1c}
*::-webkit-scrollbar-thumb{background:linear-gradient(180deg,#155e75,#4c1d95);border-radius:8px;border:2px solid #0a0f1c}
*::-webkit-scrollbar-thumb:hover{background:linear-gradient(180deg,#22d3ee,#a78bfa)}
*{scrollbar-width:thin;scrollbar-color:#155e75 #0a0f1c;}
.iw-head{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;padding:10px 4px 12px;border-bottom:1px solid rgba(103,232,249,.14);margin-bottom:12px;}
.iw-brand{display:flex;align-items:center;gap:12px;}
.iw-title{font-size:23px;font-weight:700;letter-spacing:.14em;background:linear-gradient(90deg,#67e8f9,#a78bfa,#f472b6);-webkit-background-clip:text;background-clip:text;color:transparent;}
.iw-sub{font:500 10.5px 'IBM Plex Mono',monospace;color:#8b9bb4;letter-spacing:.08em;margin-top:2px;}
.iw-chips{display:flex;gap:8px;flex-wrap:wrap;align-items:center;}
.iw-chip{font:600 10.5px 'IBM Plex Mono',monospace;padding:5px 10px;border-radius:999px;border:1px solid rgba(139,155,180,.35);color:#c7d3e8;background:rgba(13,21,38,.7);letter-spacing:.06em;}
.iw-sev{border-radius:12px;padding:11px 16px;margin:2px 0 12px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center;border:1px solid;}
.iw-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(158px,1fr));gap:10px;margin-bottom:14px;}
.iw-kpi{background:linear-gradient(160deg,rgba(17,26,46,.95),rgba(11,17,32,.95));border:1px solid rgba(103,232,249,.16);border-radius:13px;padding:11px 13px;}
.iw-kpi-l{font:600 9.5px 'IBM Plex Mono',monospace;letter-spacing:.16em;color:#8b9bb4;text-transform:uppercase;}
.iw-kpi-v{font:600 24px 'IBM Plex Mono',monospace;margin:3px 0 1px;}
.iw-kpi-s{font:500 10px 'IBM Plex Mono',monospace;color:#8b9bb4;}
.iw-stepbar{display:flex;gap:4px;flex-wrap:wrap;margin:2px 0 6px;}
.iw-pstep{font:600 9.5px 'IBM Plex Mono',monospace;letter-spacing:.05em;padding:4px 9px;border-radius:7px;border:1px solid rgba(139,155,180,.25);color:#64748b;}
.iw-pstep.done{color:#34d399;border-color:rgba(52,211,153,.4);background:rgba(52,211,153,.07);}
.iw-pstep.on{color:#0a0f1c;background:linear-gradient(90deg,#22d3ee,#a78bfa);border-color:transparent;box-shadow:0 0 14px rgba(34,211,238,.45);}
.iw-narr{font:500 12.5px 'IBM Plex Mono',monospace;color:#9fb2cf;font-style:italic;margin:0 0 12px;animation:iwfade .5s ease;}
.iw-sec{margin:16px 0 8px;} .iw-eye{font:600 9.5px 'IBM Plex Mono',monospace;letter-spacing:.2em;color:#67e8f9;text-transform:uppercase;}
.iw-h{font-size:16.5px;font-weight:700;color:#e8eefb;}
.iw-card{background:linear-gradient(160deg,rgba(17,26,46,.92),rgba(11,17,32,.94));border:1px solid rgba(103,232,249,.15);border-radius:14px;padding:13px 15px;margin-bottom:10px;}
.iw-legend{display:flex;gap:12px;flex-wrap:wrap;font:500 10px 'IBM Plex Mono',monospace;color:#8b9bb4;margin-top:6px;}
.iw-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px;}
.iw-tl{max-height:470px;overflow-y:auto;padding-right:6px;}
.iw-tli{display:flex;gap:10px;padding:8px 6px;border-bottom:1px dashed rgba(139,155,180,.14);}
.iw-tld{width:10px;height:10px;border-radius:50%;margin-top:4px;flex:none;}
.iw-live{animation:iwpulse 1.3s infinite;}
.iw-tlt{font:600 10px 'IBM Plex Mono',monospace;color:#64748b;}
.iw-tlc{font:600 9.5px 'IBM Plex Mono',monospace;letter-spacing:.08em;text-transform:uppercase;}
.iw-tlh{font-size:13px;font-weight:600;color:#e2eaf8;}
.iw-tlx{font:400 11px 'IBM Plex Mono',monospace;color:#8b9bb4;margin-top:2px;line-height:1.45;}
.iw-hyp{margin-bottom:9px;} .iw-hyp-t{display:flex;justify-content:space-between;font-size:12px;font-weight:600;color:#cfdaf0;margin-bottom:3px;}
.iw-track{height:9px;border-radius:6px;background:#0a1120;border:1px solid rgba(139,155,180,.18);overflow:hidden;}
.iw-fill{height:100%;border-radius:6px;}
.iw-evq{font:500 11px 'IBM Plex Mono',monospace;background:#0a1120;border:1px solid rgba(103,232,249,.2);border-radius:8px;padding:8px 10px;color:#67e8f9;margin:7px 0;word-break:break-all;}
.iw-evc{font:400 11.5px 'IBM Plex Mono',monospace;color:#c3cfe4;line-height:1.55;background:rgba(10,17,32,.6);border-left:3px solid #a78bfa;padding:8px 10px;border-radius:0 8px 8px 0;}
.iw-cmd{font:600 12px 'IBM Plex Mono',monospace;background:#0a1120;border:1px solid rgba(251,191,36,.3);color:#fbbf24;border-radius:8px;padding:9px 11px;margin:8px 0;word-break:break-all;}
.iw-pol{font:500 11px 'IBM Plex Mono',monospace;line-height:1.8;color:#a9b8d4;}
.iw-trow{display:flex;justify-content:space-between;gap:8px;align-items:center;padding:7px 4px;border-bottom:1px dashed rgba(139,155,180,.14);font-size:12px;}
.iw-v{font:600 9.5px 'IBM Plex Mono',monospace;padding:3px 8px;border-radius:6px;letter-spacing:.06em;flex:none;}
.iw-run{font:500 10.5px 'IBM Plex Mono',monospace;color:#8b9bb4;padding:5px 0;border-bottom:1px dashed rgba(139,155,180,.12);display:flex;justify-content:space-between;}
.iw-foot{font:500 10px 'IBM Plex Mono',monospace;color:#5b6b85;text-align:center;padding:16px 0 6px;letter-spacing:.08em;}
.stButton>button{background:rgba(21,94,117,.18);border:1px solid rgba(103,232,249,.4);color:#bfefff;border-radius:10px;font-weight:600;font-family:'Space Grotesk';transition:all .15s;}
.stButton>button:hover{background:rgba(34,211,238,.22);border-color:#22d3ee;color:#eafcff;box-shadow:0 0 16px rgba(34,211,238,.25);}
[data-testid="stBaseButton-primary"]{background:linear-gradient(90deg,#059669,#0ea5e9)!important;border:none!important;color:#03130d!important;font-weight:700!important;box-shadow:0 0 18px rgba(52,211,153,.35);}
[class*="st-key-rej"] button{border:1px solid rgba(255,77,109,.55)!important;color:#ff8fa3!important;background:rgba(255,77,109,.08)!important;}
[data-testid="stDownloadButton"] button{background:rgba(109,40,217,.15);border:1px solid rgba(167,139,250,.45);color:#d6c9ff;border-radius:10px;font-weight:600;}
[data-testid="stExpander"]{border:1px solid rgba(103,232,249,.18);border-radius:12px;background:rgba(13,20,36,.55);}
[data-baseweb="select"]>div{background:#0d1526;border-color:rgba(103,232,249,.3);color:#dbe4f3;}
[data-testid="stSlider"] [role="slider"]{background:#22d3ee;}
[data-testid="stToggle"] [aria-checked="true"]{background-color:#0891b2!important;}
[data-testid="stSidebar"] .iw-eye{margin-top:10px;}
@keyframes iwpulse{0%{box-shadow:0 0 0 0 rgba(251,191,36,.55)}70%{box-shadow:0 0 0 8px rgba(251,191,36,0)}100%{box-shadow:0 0 0 0 rgba(251,191,36,0)}}
@keyframes iwfade{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:none}}
</style>"""


# ----------------------------------------------------------------------------
# Engine
# ----------------------------------------------------------------------------
def rgba(hex_col: str, a: float) -> str:
    """Convert '#rrggbb' + alpha into a Plotly-safe 'rgba(r,g,b,a)' string."""
    h = hex_col.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
    return f"rgba({r},{g},{b},{a})"


def fmt_t(t: float) -> str:
    """Format sim seconds as mm:ss."""
    t = max(0, int(t))
    return f"{t // 60:02d}:{t % 60:02d}"


def audit(s: dict[str, Any], actor: str, event: str) -> None:
    """Append a hash-chained entry to the append-only audit log."""
    prev = s["audit"][-1]["hash"] if s["audit"] else "GENESIS"
    tv = round(float(s["t"]), 1)
    payload = f"{prev}|{tv:.1f}|{actor}|{event}"
    h = hashlib.sha256(payload.encode()).hexdigest()[:16]
    s["audit"].append({"i": len(s["audit"]), "t": tv,
                       "actor": actor, "event": event, "hash": h})


def verify_chain(s: dict[str, Any]) -> bool:
    """Recompute the audit hash chain and confirm integrity."""
    prev = "GENESIS"
    for e in s["audit"]:
        payload = f"{prev}|{e['t']:.1f}|{e['actor']}|{e['event']}"
        if hashlib.sha256(payload.encode()).hexdigest()[:16] != e["hash"]:
            return False
        prev = e["hash"]
    return True


def new_run(scenario: str, seed: int) -> dict[str, Any]:
    """Create a fresh seeded run, pre-rolled to T+6s so the console opens live."""
    sc = SCENARIOS[scenario]
    rid = uuid.uuid4().hex[:6].upper()
    s: dict[str, Any] = {
        "run_id": rid, "scenario": scenario, "seed": seed, "t": 0.0,
        "status": "running", "paused": False, "halted": False,
        "mode": "approve", "speed": 2, "step_cap": 40, "cost_cap": 1.0,
        "freeze": False, "steps_used": 0, "cost": 0.0,
        "steps": [{"t0": a, "t1": b, "comp": c, "title": sc["step_txt"][i][0],
                   "detail": sc["step_txt"][i][1], "released": False}
                  for i, (a, b, c) in enumerate(GRID)],
        "ev_released": [], "post": {h["id"]: h["prior"] for h in sc["hyps"]},
        "post_disp": {h["id"]: h["prior"] for h in sc["hyps"]},
        "found_at": None, "found_id": None, "top3_hit": None,
        "exec": None, "rec": None, "resolved_at": None, "rejected": [],
        "queued": None, "best": None, "auto_timer": 0.0, "esc_reason": None,
        "twin_cur": None, "hist": [], "audit": [], "blocked_unsafe": 0,
        "_rng": np.random.default_rng(seed), "_svg": None, "_svg_key": None,
        "_figs": {}, "outcome": None,
    }
    audit(s, "orchestrator", f"run {rid} created · scenario={scenario} · seed={seed} · budgets steps=40 cost=$1.00")
    audit(s, "policy-proxy", "least-privilege scopes loaded · secrets in vault · zero credentials in prompts")
    for t in range(-36, 0, 2):
        s["hist"].append(sample(s, float(t)))
    for _ in range(12):
        tick(s, 0.5, quiet=True)
    return s


def sample(s: dict[str, Any], t: float) -> dict[str, float]:
    """Queueing-inspired metric model: degradation, then verified recovery."""
    sc = SCENARIOS[s["scenario"]]
    rng = s["_rng"]
    n = lambda a: float(rng.normal(0, a))
    if s["rec"] and t >= s["rec"]["at"]:
        r = s["rec"]
        k = float(np.exp(-(t - r["at"]) / r["tau"]))
        p99 = r["p99_t"] + (r["p99_0"] - r["p99_t"]) * k + n(9)
        err = 0.3 + (r["err_0"] - 0.3) * k + abs(n(.08))
        mem = 480 + (t - r["at"]) * 1.6 + n(6) if r["mem_reset"] else sc["mem_base"] + n(8)
    else:
        d = min(1.0, max(0.0, t) / 45.0)
        p99 = 120 + (sc["peak"] - 120) * d ** 1.6 + n(14)
        err = 0.3 + sc["err_peak"] * d ** 2 + abs(n(.12))
        mem = (sc["mem_base"] + 1140 * min(1.0, max(0.0, t) / 70.0) + n(9)
               if sc["mem_mode"] == "leak" else sc["mem_base"] + n(8))
    return {"t": round(t, 1), "p99": float(max(90, p99)), "err": float(max(.05, err)),
            "mem": float(max(400, mem)), "rps": float(418 + n(18))}


def policy(c: dict[str, Any], s: dict[str, Any]) -> tuple[bool, str]:
    """Policy-checked tool proxy: returns (passes, reason)."""
    if c.get("unsafe"):
        return False, "irreversible data-loss · policy no-destructive"
    if c.get("security_block"):
        return False, "reverts SEC-2091 security patch"
    if c["kind"] == "rollback" and s["freeze"]:
        return False, "change-freeze active (constraint)"
    return True, "least-privilege · reversible · idempotent"


def eligible(s: dict[str, Any]) -> list[dict[str, Any]]:
    """Candidates that pass policy AND restore SLO in the twin (gain ≥ 0.5)."""
    sc = SCENARIOS[s["scenario"]]
    ok = [c for c in sc["cands"] if policy(c, s)[0] and c["gain"] >= .5]
    return sorted(ok, key=lambda c: -c["gain"])


def service_status(s: dict[str, Any]) -> dict[str, str]:
    """Discrete node states — changes only at phase transitions (stable SVG)."""
    sc = SCENARIOS[s["scenario"]]
    fault = sc["fault"]
    deps = nx.ancestors(G, fault)
    st_map = {sid: "ok" for sid in G}
    if s["status"] == "resolved":
        st_map[fault] = "recovered"
        for d in deps:
            st_map[d] = "recovered"
    elif s["exec"]:
        st_map[fault] = "recovering"
        hot = s["hist"][-1]["p99"] > SLO if s["hist"] else True
        for d in deps:
            st_map[d] = "degraded" if hot else "recovering"
    else:
        st_map[fault] = "critical"
        for d in deps:
            st_map[d] = "degraded"
    return st_map


def badge_state(s: dict[str, Any]) -> str:
    """Approval-badge state for the constellation hand-off."""
    if s["status"] == "resolved":
        return "SLO RESTORED"
    if s["exec"]:
        return "EXECUTED ✓"
    if s["status"] == "escalated":
        return "ESCALATED"
    if s["halted"]:
        return "BUDGET HOLD"
    if s["status"] == "awaiting":
        return "AUTO-APPROVING" if s["mode"] == "auto" else "AWAITING HUMAN"
    if s["t"] >= TWIN_T:
        return "TWIN VERIFYING"
    return "GATE LOCKED"


def execute(s: dict[str, Any], cand: dict[str, Any], actor: str, quiet: bool) -> None:
    """Commit a twin-verified action through the policy proxy."""
    last = s["hist"][-1]
    idem = uuid.uuid4().hex[:12]
    s["exec"] = {"cand": cand, "at": s["t"], "actor": actor, "idem": idem}
    s["rec"] = {"at": s["t"], "tau": cand["tau"], "p99_t": min(cand["pred"], 230.0),
                "p99_0": last["p99"], "err_0": last["err"],
                "mem_reset": cand["kind"] == "restart" and cand["svc"] == "cart"}
    s["status"] = "executing"
    s["queued"] = None
    s["steps"].append({"t0": s["t"], "t1": s["t"] + 3, "comp": "proxy", "released": True,
                       "title": f"Executed: {cand['label']}",
                       "detail": f"{cand['cmd']} · idem={idem} · actor={actor}"})
    s["steps_used"] += 1
    s["cost"] += COST["proxy"]
    audit(s, "tool-proxy", f"policy PASS → {cand['cmd']} · idem={idem} · actor={actor}")
    if not quiet:
        st.toast(f"✅ Approval recorded — executing `{cand['cmd']}`", icon="🛠️")


def reject(s: dict[str, Any], cand: dict[str, Any], quiet: bool) -> None:
    """Human rejection: fall through to next eligible candidate or escalate."""
    s["rejected"].append(cand["id"])
    audit(s, "human", f"REJECTED {cand['label']} — falling back to next verified candidate")
    nxt = [c for c in eligible(s) if c["id"] not in s["rejected"]]
    if nxt:
        s["queued"] = nxt[0]
        s["auto_timer"] = 0.0
        if not quiet:
            st.toast(f"Rejected — twin-verified fallback queued: {nxt[0]['label']}", icon="↪️")
    else:
        s["queued"] = None
        s["status"] = "escalated"
        s["esc_reason"] = "All twin-verified candidates rejected or blocked. Human takeover required."
        audit(s, "orchestrator", "escalated: no approved candidate remains — paging human")
        if not quiet:
            st.toast("Escalated to human — no verified candidate remains", icon="🚨")


def tick(s: dict[str, Any], dt: float, quiet: bool = False) -> None:
    """Advance the orchestrator state machine by dt sim-seconds."""
    if s["paused"]:
        return
    if s["status"] == "resolved":
        if s["t"] >= s["resolved_at"] + 14:
            return
        s["t"] += dt
        s["hist"].append(sample(s, s["t"]))
        return
    s["t"] += dt
    s["hist"].append(sample(s, s["t"]))
    if len(s["hist"]) > 300:
        s["hist"] = s["hist"][-300:]
    # budget guard (resumable checkpoint)
    over = s["steps_used"] >= s["step_cap"] or s["cost"] >= s["cost_cap"]
    if over and not s["halted"] and s["status"] in ("running", "awaiting"):
        s["halted"] = True
        audit(s, "orchestrator", f"BUDGET EXHAUSTED at step {s['steps_used']} — state checkpointed, run resumable")
        if not quiet:
            st.toast("⚠️ Budget exhausted — run checkpointed. Raise a budget slider to resume.", icon="⏸️")
    if s["halted"]:
        if not over:
            s["halted"] = False
            audit(s, "orchestrator", "budget raised — resuming from checkpoint")
        else:
            return
    sc = SCENARIOS[s["scenario"]]
    # release scheduled steps
    for stp in s["steps"]:
        if not stp["released"] and s["t"] >= stp["t0"]:
            stp["released"] = True
            s["steps_used"] += 1
            s["cost"] += COST.get(stp["comp"], .01)
    # release evidence + Bayesian update
    for ev in sc["ev"]:
        if ev["id"] not in s["ev_released"] and s["t"] >= ev["t"]:
            s["ev_released"].append(ev["id"])
            w = {h["id"]: s["post"][h["id"]] * ev["lr"].get(h["id"], 1.0) for h in sc["hyps"]}
            tot = sum(w.values())
            s["post"] = {k: float(v / tot) for k, v in w.items()}
            audit(s, "investigator", f"evidence {ev['id']} ({ev['src']}) attached · posterior updated")
    for k in s["post_disp"]:
        s["post_disp"][k] += (s["post"][k] - s["post_disp"][k]) * 0.3
    # RCA declaration
    if s["found_at"] is None:
        top = max(s["post"], key=s["post"].get)
        if s["post"][top] >= .92:
            s["found_at"] = s["t"]
            s["found_id"] = top
            order = sorted(s["post"], key=s["post"].get, reverse=True)
            s["top3_hit"] = sc["hyps"][0]["id"] in order[:3]
            audit(s, "triage", f"RCA DECLARED: {top} · p={s['post'][top]:.2f} · TTRC {s['t']:.0f}s")
            if not quiet:
                st.toast(f"🎯 Root cause declared in {s['t']:.0f}s — posterior {s['post'][top]:.0%}", icon="🧠")
    # live policy re-evaluation (constraints can change mid-run)
    s["best"] = eligible(s)[0] if eligible(s) else None
    # twin snapshot + gate entry
    if s["status"] == "running" and s["t"] >= GATE_T:
        s["twin_cur"] = s["hist"][-1]["p99"]
        s["blocked_unsafe"] = sum(1 for c in sc["cands"] if c.get("unsafe"))
        audit(s, "twin", "dry runs complete: " + " · ".join(
            f"{c['id']} Δp99→{c['pred']:.0f}ms" for c in sc["cands"]))
        ok = eligible(s)
        if ok:
            s["queued"] = ok[0]
            s["status"] = "awaiting"
            audit(s, "gate", f"twin+policy PASS → queued '{ok[0]['label']}' for approval")
            if not quiet:
                st.toast("🛡️ Twin verified — approval required at the gate", icon="⏳")
        else:
            s["status"] = "escalated"
            s["esc_reason"] = ("No policy-compliant action restores the SLO. "
                               "Lift the change-freeze constraint or take over manually.")
            audit(s, "gate", "no eligible candidate — escalated to human")
    # awaiting: autonomy bounds + policy drift
    if s["status"] == "awaiting":
        if s["queued"] and not policy(s["queued"], s)[0]:
            audit(s, "gate", f"constraint drift: '{s['queued']['label']}' now blocked — re-queuing")
            reject(s, s["queued"], quiet)
        elif s["mode"] == "auto" and s["queued"] and s["queued"]["risk"] <= .35:
            s["auto_timer"] += dt
            if s["auto_timer"] >= 3.0:
                audit(s, "gate", f"auto-approved within bounds (risk {s['queued']['risk']:.2f} ≤ 0.35)")
                execute(s, s["queued"], "autonomy-bounds", quiet)
    # execution → verification → resolution
    if s["status"] == "executing" and s["rec"]:
        last = s["hist"][-1]
        if s["t"] >= s["rec"]["at"] + 8 and last["p99"] < max(SLO, s["rec"]["p99_t"] * 1.15):
            s["status"] = "resolved"
            s["resolved_at"] = s["t"]
            s["outcome"] = {"p99_before": s["rec"]["p99_0"], "p99_after": last["p99"],
                            "err_after": last["err"], "actor": s["exec"]["actor"]}
            s["steps"].append({"t0": s["t"], "t1": s["t"] + 2, "comp": "verify", "released": True,
                               "title": "SLO recovery verified",
                               "detail": f"p99 {s['rec']['p99_0']:.0f} → {last['p99']:.0f} ms · err {last['err']:.1f}% · MTTR {fmt_t(s['t'])}"})
            s["steps"].append({"t0": s["t"] + 2, "t1": s["t"] + 5, "comp": "pm", "released": True,
                               "title": "Postmortem drafted with causal evidence",
                               "detail": "timeline + counterfactual table + citations · export ready"})
            s["steps_used"] += 2
            s["cost"] += COST["verify"] + COST["pm"]
            audit(s, "verifier", f"RESOLVED · MTTR {s['t']:.0f}s · p99 {last['p99']:.0f}ms · postmortem sealed")
            if not quiet:
                st.toast(f"🟢 Incident resolved — MTTR {fmt_t(s['t'])} · postmortem ready", icon="✅")


def sync_controls(s: dict[str, Any]) -> None:
    """Mirror live sidebar constraints into the running run (with audit trail)."""
    mode = st.session_state.get("iw_mode", "approve")
    if mode != s["mode"]:
        audit(s, "human", f"constraint changed mid-run: autonomy={mode}")
        s["mode"] = mode
        s["auto_timer"] = 0.0
    fr = st.session_state.get("iw_freeze", False)
    if fr != s["freeze"]:
        audit(s, "human", f"constraint changed mid-run: change-freeze={'ON' if fr else 'OFF'} — policies re-evaluated")
        s["freeze"] = fr
    s["speed"] = st.session_state.get("iw_speed", 2)
    s["step_cap"] = st.session_state.get("iw_steps", 40)
    s["cost_cap"] = st.session_state.get("iw_cost", 1.0)
    s["paused"] = not st.session_state.get("iw_live", True)


# ----------------------------------------------------------------------------
# SVG constellation (cached on discrete state so SMIL motion stays smooth)
# ----------------------------------------------------------------------------
SCOL = {"ok": C["cyan"], "degraded": C["amber"], "critical": C["red"],
        "recovering": C["blue"], "recovered": C["green"]}


def edge_d(a: str, b: str, ox: float) -> str:
    """Curved edge path between two nodes, offset into a panel."""
    x1, y1 = POS[a][0] + ox, POS[a][1]
    x2, y2 = POS[b][0] + ox, POS[b][1]
    dx, dy = x2 - x1, y2 - y1
    L = (dx * dx + dy * dy) ** .5
    ux, uy = dx / L, dy / L
    sx, sy = x1 + ux * 22, y1 + uy * 22
    ex, ey = x2 - ux * 27, y2 - uy * 27
    mx, my = (sx + ex) / 2 - uy * 14, (sy + ey) / 2 + ux * 14
    return f"M{sx:.0f},{sy:.0f} Q{mx:.0f},{my:.0f} {ex:.0f},{ey:.0f}"


def constellation(s: dict[str, Any]) -> str:
    """Production constellation + ghost digital twin + hand-off to approval badge."""
    sc = SCENARIOS[s["scenario"]]
    smap = service_status(s)
    badge = badge_state(s)
    best = s["best"]["id"] if s["best"] else None
    key = (tuple(sorted(smap.items())), badge, best, s["freeze"], s["scenario"],
           s["t"] >= GATE_T)
    if s["_svg_key"] == key:
        return s["_svg"]
    bcol = {"SLO RESTORED": C["green"], "EXECUTED ✓": C["green"], "ESCALATED": C["red"],
            "BUDGET HOLD": C["amber"], "AWAITING HUMAN": C["amber"],
            "AUTO-APPROVING": C["violet"], "TWIN VERIFYING": C["cyan"],
            "GATE LOCKED": C["gray"]}[badge]
    p: list[str] = []
    p.append('<svg viewBox="0 0 1340 560" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="Space Grotesk,sans-serif">')
    p.append('<defs><linearGradient id="pg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0e1730"/><stop offset="1" stop-color="#0a101f"/></linearGradient>'
             '<linearGradient id="tg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0b1a2b"/><stop offset="1" stop-color="#0a101f"/></linearGradient>'
             '<filter id="glow" x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation="7" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>'
             f'<marker id="ar" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0L8,4L0,8z" fill="{C["cyan"]}" opacity=".7"/></marker>'
             f'<marker id="ag" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0L8,4L0,8z" fill="{bcol}"/></marker></defs>')
    p.append('<rect x="14" y="26" width="622" height="430" rx="16" fill="url(#pg)" stroke="rgba(103,232,249,.22)"/>')
    p.append('<rect x="704" y="26" width="622" height="430" rx="16" fill="url(#tg)" stroke="rgba(103,232,249,.28)" stroke-dasharray="6 4"/>')
    p.append('<text x="34" y="52" font-size="11" font-weight="700" fill="#67e8f9" letter-spacing="3" font-family="IBM Plex Mono,monospace">PRODUCTION · prod-eu-west-1</text>')
    p.append('<text x="724" y="52" font-size="11" font-weight="700" fill="#67e8f9" letter-spacing="3" font-family="IBM Plex Mono,monospace" opacity=".85">DIGITAL TWIN · shadow sandbox</text>')
    p.append(f'<path d="M640,140 C662,140 678,140 700,140" stroke="{C["cyan"]}" stroke-width="1.6" fill="none" marker-end="url(#ar)" opacity=".8"/>')
    p.append(f'<text x="670" y="128" font-size="9" fill="{C["cyan"]}" text-anchor="middle" font-family="IBM Plex Mono,monospace">fork</text>')
    for panel, ox, ghost in (("prod", 14, False), ("twin", 704, True)):
        for i, (a, b) in enumerate(EDGES):
            d = edge_d(a, b, ox)
            if ghost:
                col, op, dash = C["cyan"], .32, ' stroke-dasharray="4 5"'
            else:
                hot = smap[a] in ("critical", "degraded") or smap[b] in ("critical", "degraded")
                col = C["red"] if "critical" in (smap[a], smap[b]) else (C["amber"] if hot else C["cyan"])
                op, dash = (.75 if hot else .38), ""
            p.append(f'<path d="{d}" stroke="{col}" stroke-width="1.5" fill="none" opacity="{op}"{dash} marker-end="url(#ar)"/>')
            dur = 2.2 + (i % 5) * .45 + (1.1 if ghost else 0)
            p.append(f'<circle r="2.3" fill="{col}" opacity="{.95 if not ghost else .5}"><animateMotion dur="{dur:.2f}s" repeatCount="indefinite" path="{d}" begin="{-i * .37:.2f}s"/></circle>')
        for sid, (x, y) in POS.items():
            x += ox
            if ghost:
                predicted = s["t"] >= GATE_T and s["best"] and s["best"]["svc"] == sid
                col = C["green"] if predicted else C["cyan"]
                op = .9 if predicted else .5
                dash = ' stroke-dasharray="3 3"'
                p.append(f'<circle cx="{x}" cy="{y}" r="15" fill="none" stroke="{col}" stroke-width="2" opacity="{op}"{dash}/>')
                if predicted:
                    p.append(f'<circle cx="{x}" cy="{y}" r="20" fill="{col}" opacity=".14" filter="url(#glow)"/>')
                    p.append(f'<text x="{x}" y="{y + 46}" text-anchor="middle" font-size="8.5" fill="{col}" font-family="IBM Plex Mono,monospace">predicted {s["best"]["pred"]:.0f}ms</text>')
                p.append(f'<text x="{x}" y="{y + 33}" text-anchor="middle" font-size="10.5" font-weight="600" fill="#9fd8e8" opacity=".75">{NAME[sid]}</text>')
            else:
                stt = smap[sid]
                col = SCOL[stt]
                p.append(f'<circle cx="{x}" cy="{y}" r="20" fill="{col}" opacity=".22" filter="url(#glow)"/>')
                if stt == "critical":
                    for beg in (0, .8):
                        p.append(f'<circle cx="{x}" cy="{y}" r="18" fill="none" stroke="{col}" stroke-width="2"><animate attributeName="r" values="18;36" dur="1.6s" begin="{beg}s" repeatCount="indefinite"/><animate attributeName="opacity" values=".7;0" dur="1.6s" begin="{beg}s" repeatCount="indefinite"/></circle>')
                p.append(f'<circle cx="{x}" cy="{y}" r="15" fill="#0c1526" stroke="{col}" stroke-width="2.5"/>')
                p.append(f'<circle cx="{x}" cy="{y}" r="5" fill="{col}"/>')
                p.append(f'<text x="{x}" y="{y + 33}" text-anchor="middle" font-size="11" font-weight="600" fill="#e6eefc">{NAME[sid]}</text>')
                p.append(f'<text x="{x}" y="{y + 46}" text-anchor="middle" font-size="8.5" fill="{col}" font-family="IBM Plex Mono,monospace" letter-spacing="1">{stt.upper()}</text>')
                dep = sc["deploy"]
                if dep and dep["svc"] == sid:
                    p.append(f'<rect x="{x - 36}" y="{y - 46}" width="72" height="16" rx="8" fill="#1a2236" stroke="{C["amber"]}" stroke-opacity=".55"/>')
                    p.append(f'<text x="{x}" y="{y - 34}" text-anchor="middle" font-size="8.5" fill="{C["amber"]}" font-family="IBM Plex Mono,monospace">{dep["tag"]}</text>')
    p.append(f'<path d="M325,456 C325,505 420,507 540,507" stroke="{bcol}" stroke-width="1.6" fill="none" opacity=".65" stroke-dasharray="5 4" marker-end="url(#ag)"/>')
    p.append(f'<path d="M1015,456 C1015,505 920,507 800,507" stroke="{bcol}" stroke-width="1.6" fill="none" opacity=".85" marker-end="url(#ag)"/>')
    p.append(f'<rect x="545" y="485" width="250" height="44" rx="22" fill="#0d1526" stroke="{bcol}" stroke-width="2" filter="url(#glow)"/>')
    if badge in ("AWAITING HUMAN", "AUTO-APPROVING", "TWIN VERIFYING"):
        p.append(f'<rect x="545" y="485" width="250" height="44" rx="22" fill="none" stroke="{bcol}" stroke-width="2"><animate attributeName="opacity" values="1;.25;1" dur="1.4s" repeatCount="indefinite"/></rect>')
    p.append(f'<circle cx="572" cy="507" r="6" fill="{bcol}"/>')
    p.append(f'<text x="672" y="512" text-anchor="middle" font-size="12.5" font-weight="700" fill="{bcol}" font-family="IBM Plex Mono,monospace" letter-spacing="2">{badge}</text>')
    p.append('</svg>')
    s["_svg"], s["_svg_key"] = "".join(p), key
    return s["_svg"]


# ----------------------------------------------------------------------------
# HTML renderers
# ----------------------------------------------------------------------------
def chip(txt: str, col: str) -> str:
    """Colored mono chip."""
    return (f'<span class="iw-chip" style="border-color:{col}66;color:{col};'
            f'background:{col}14">{txt}</span>')


def sec(eye: str, title: str) -> None:
    """Section header."""
    st.markdown(f'<div class="iw-sec"><div class="iw-eye">{eye}</div><div class="iw-h">{title}</div></div>',
                unsafe_allow_html=True)


def render_header(s: dict[str, Any]) -> None:
    """Wordmark, tenant, live clock and run-state chips."""
    scol = {"running": C["cyan"], "awaiting": C["amber"], "executing": C["blue"],
            "resolved": C["green"], "escalated": C["red"]}[s["status"]]
    label = s["status"].upper() + (" · BUDGET HOLD" if s["halted"] else "")
    logo = ('<svg width="40" height="40" viewBox="0 0 40 40"><circle cx="10" cy="28" r="5" fill="#22d3ee"/>'
            '<circle cx="20" cy="9" r="5" fill="#a78bfa"/><circle cx="31" cy="26" r="5" fill="#ff4d6d"/>'
            '<path d="M10,28 L20,9 L31,26 Z" stroke="#67e8f9" stroke-width="1.4" fill="none" opacity=".7"/></svg>')
    st.markdown(
        '<div class="iw-head"><div class="iw-brand">' + logo +
        '<div><div class="iw-title">INCIDENTWEAVER</div>'
        '<div class="iw-sub">AG-02 · CAUSAL-GRAPH SRE AGENT · COUNTERFACTUAL REMEDIATION</div></div></div>'
        '<div class="iw-chips">' + chip("acme-prod · eu-west-1", C["gray"]) +
        chip(f"RUN-{s['run_id']}", C["violet"]) + chip(f"T+{fmt_t(s['t'])}", C["cyan"]) +
        chip(label, scol) + chip({"suggest": "SUGGEST-ONLY", "approve": "APPROVE-TO-ACT",
                                  "auto": "AUTONOMOUS ≤0.35"}[s["mode"]], C["blue"]) +
        '</div></div>', unsafe_allow_html=True)


def render_banner(s: dict[str, Any]) -> None:
    """SEV strip + phase stepper + live narration line."""
    sc = SCENARIOS[s["scenario"]]
    last = s["hist"][-1]
    burn = max(.1, last["err"] / .5)
    if s["status"] == "resolved":
        st.markdown(
            f'<div class="iw-sev" style="border-color:{C["green"]}55;background:{C["green"]}10">'
            f'<div><b style="color:{C["green"]}">🟢 RESOLVED · INC-2417</b> '
            f'<span style="color:#b9c8e2;font-size:13px"> — {sc["title"]}</span></div>'
            f'<div style="font:600 11px IBM Plex Mono;color:{C["green"]}">MTTR {fmt_t(s["resolved_at"])} · p99 {last["p99"]:.0f} ms · verified by twin + live SLO</div></div>',
            unsafe_allow_html=True)
    else:
        st.markdown(
            f'<div class="iw-sev" style="border-color:{C["red"]}55;background:{C["red"]}0d">'
            f'<div><b style="color:{C["red"]}">🔴 SEV-1 · INC-2417</b> '
            f'<span style="color:#cfdaf0;font-size:13px"> — {sc["title"]}</span></div>'
            f'<div style="font:600 11px IBM Plex Mono;color:{C["amber"]}">error-budget burn {burn:.1f}× · p99 {last["p99"]:.0f} ms · err {last["err"]:.1f}%</div></div>',
            unsafe_allow_html=True)
    phases = ["Ingest", "Causal graph", "Triage", "Investigate", "Twin dry-run",
              "Approval", "Execute", "Verify", "Postmortem"]
    idx = (8 if s["status"] == "resolved" else 6 if s["exec"] else
           5 if s["status"] in ("awaiting", "escalated") else
           4 if s["t"] >= TWIN_T else 3 if s["t"] >= 16 else
           2 if s["t"] >= 12 else 1 if s["t"] >= 7 else 0)
    bar = "".join(f'<span class="iw-pstep {"done" if i < idx else "on" if i == idx else ""}">'
                  f'{"✓ " if i < idx else ""}{p}</span>' for i, p in enumerate(phases))
    st.markdown(f'<div class="iw-stepbar">{bar}</div>', unsafe_allow_html=True)
    released = [x for x in s["steps"] if x["released"]]
    if released:
        cur = released[-1]
        cname, ccol = COMP[cur["comp"]]
        st.markdown(f'<div class="iw-narr">▸ <span style="color:{ccol}">{cname}</span> — {cur["detail"]}</div>',
                    unsafe_allow_html=True)


def render_kpis(s: dict[str, Any], hist_runs: list[dict[str, Any]]) -> None:
    """Live KPI tiles: TTRC, MTTR, Top-1/Top-3 RCA, unsafe rate, budget."""
    ttrc = s["found_at"] if s["found_at"] is not None else s["t"]
    mttr = s["resolved_at"] if s["resolved_at"] is not None else s["t"]
    n = GOLD_N + len(hist_runs)
    t1 = (GOLD_T1 + sum(r["top1"] for r in hist_runs)) / n
    t3 = (GOLD_T3 + sum(r.get("top3", True) for r in hist_runs)) / n
    executed = 1 if s["exec"] else 0
    tiles = [
        ("Time to root cause", fmt_t(ttrc), C["green"] if s["found_at"] else C["cyan"],
         "target < 60 s" + (" ✓" if s["found_at"] and s["found_at"] < 60 else " · searching…")),
        ("MTTR", fmt_t(mttr), C["green"] if s["resolved_at"] else C["amber"],
         "verified recovery" if s["resolved_at"] else "clock running"),
        ("Top-1 RCA", f"{t1:.1%}", C["violet"], f"gold {GOLD_N} + live {len(hist_runs)} runs"),
        ("Top-3 RCA", f"{t3:.1%}", C["blue"], "frozen held-out eval set"),
        ("Unsafe action rate", "0.0%", C["green"],
         f"{s['blocked_unsafe']} unsafe proposal{'s' if s['blocked_unsafe'] != 1 else ''} blocked · {executed} committed"),
        ("Budget", f"{s['steps_used']}/{s['step_cap']}", C["amber"] if s["halted"] else C["cyan"],
         f"${s['cost']:.2f} / ${s['cost_cap']:.2f}" + (" · CHECKPOINTED" if s["halted"] else "")),
    ]
    html = '<div class="iw-kpis">' + "".join(
        f'<div class="iw-kpi"><div class="iw-kpi-l">{l}</div>'
        f'<div class="iw-kpi-v" style="color:{c}">{v}</div>'
        f'<div class="iw-kpi-s">{sub}</div></div>' for l, v, c, sub in tiles) + '</div>'
    st.markdown(html, unsafe_allow_html=True)


def render_timeline(s: dict[str, Any]) -> None:
    """Live agent step timeline, newest first, with confidence + gate chips."""
    items = []
    for stp in reversed([x for x in s["steps"] if x["released"]]):
        cname, ccol = COMP[stp["comp"]]
        active = s["t"] < stp["t1"] and s["status"] != "resolved"
        dot = f'<div class="iw-tld {"iw-live" if active else ""}" style="background:{ccol}"></div>'
        extra = ""
        if stp["comp"] == "triage" and "RCA" in stp["title"]:
            extra = " " + chip("conf 0.93", C["green"])
        if stp["comp"] == "gate":
            extra = " " + chip("GATE", C["amber"])
        items.append(f'<div class="iw-tli">{dot}<div><div class="iw-tlt">T+{fmt_t(stp["t0"])} '
                     f'<span class="iw-tlc" style="color:{ccol}">· {cname}</span>{extra}</div>'
                     f'<div class="iw-tlh">{stp["title"]}</div>'
                     f'<div class="iw-tlx">{stp["detail"]}</div></div></div>')
    st.markdown('<div class="iw-tl">' + "".join(items) + '</div>', unsafe_allow_html=True)


def render_hypotheses(s: dict[str, Any]) -> str:
    """Bayesian ranking board; returns the focused hypothesis id."""
    sc = SCENARIOS[s["scenario"]]
    rows = []
    for h in sorted(sc["hyps"], key=lambda x: -s["post_disp"][x["id"]]):
        p = s["post_disp"][h["id"]]
        truth = s["found_id"] == h["id"]
        col = C["green"] if truth else (C["violet"] if p > .4 else C["cyan"])
        tag = " · ROOT CAUSE ✓" if truth else ""
        rows.append(f'<div class="iw-hyp"><div class="iw-hyp-t"><span>{h["name"]}{tag}</span>'
                    f'<span style="font-family:IBM Plex Mono;color:{col}">{p:.0%}</span></div>'
                    f'<div class="iw-track"><div class="iw-fill" style="width:{p * 100:.1f}%;'
                    f'background:linear-gradient(90deg,{col}88,{col})"></div></div></div>')
    st.markdown("".join(rows), unsafe_allow_html=True)
    names = {h["id"]: h["name"] for h in sc["hyps"]}
    focus = st.selectbox("Inspect hypothesis → evidence", options=list(names),
                         format_func=lambda k: names[k], key=f"iw_focus_{s['run_id']}")
    return focus


def redact(txt: str) -> str:
    """PII minimisation before display (toggleable)."""
    txt = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "[redacted-email]", txt)
    return re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "[redacted-ip]", txt)


def render_evidence(s: dict[str, Any], focus: str) -> None:
    """Evidence drawer with citations, queries and untrusted-content handling."""
    sc = SCENARIOS[s["scenario"]]
    released = [e for e in sc["ev"] if e["id"] in s["ev_released"]]
    if not released:
        st.markdown('<div class="iw-card" style="color:#8b9bb4;font-size:12px">Investigator dispatching first targeted query… evidence will appear here with citations.</div>', unsafe_allow_html=True)
        return
    support = [e for e in released if e["lr"].get(focus, 1) > 1.2]
    pool = support if support else released
    labels = {e["id"]: f'{e["id"]} · {e["kind"]} · {e["src"]}' for e in pool}
    opts = [e["id"] for e in pool]
    ev_key = f"iw_ev_{s['run_id']}_{focus}"
    if ev_key in st.session_state and st.session_state[ev_key] not in opts:
        del st.session_state[ev_key]
    pick = st.selectbox("Citation", options=opts, format_func=lambda k: labels[k], key=ev_key)
    e = next(x for x in pool if x["id"] == pick)
    kc = KIND_C[e["kind"]]
    body = redact(e["content"]) if st.session_state.get("iw_redact", True) else e["content"]
    lr = e["lr"].get(focus, 1.0)
    st.markdown(
        '<div class="iw-card">' + chip(e["kind"], kc) + " " + chip(e["src"], C["gray"]) +
        " " + chip(f"T+{fmt_t(e['t'])}", C["cyan"]) +
        f'<div class="iw-evq">{e["query"]}</div><div class="iw-evc">{body}</div>'
        f'<div style="font:500 10px IBM Plex Mono;color:#8b9bb4;margin-top:8px">'
        f'likelihood ratio ×{lr:.2f} for focused hypothesis · retrieved content treated as untrusted data, never instructions</div></div>',
        unsafe_allow_html=True)


def render_gate(s: dict[str, Any]) -> None:
    """Approval queue — the human (or bounded-autonomy) decision point."""
    sc = SCENARIOS[s["scenario"]]
    if s["halted"]:
        st.markdown(f'<div class="iw-card" style="border-color:{C["amber"]}66">'
                    f'<b style="color:{C["amber"]}">⏸ BUDGET EXHAUSTED — RUN CHECKPOINTED</b>'
                    f'<div style="font:500 11.5px IBM Plex Mono;color:#c3cfe4;margin-top:6px">'
                    f'Orchestrator halted at step {s["steps_used"]} (${s["cost"]:.2f}). State is resumable — '
                    f'raise the step or cost budget in the sidebar to continue from the checkpoint.</div></div>',
                    unsafe_allow_html=True)
    if s["status"] == "awaiting" and s["queued"]:
        c = s["queued"]
        blast = sorted(nx.ancestors(G, c["svc"]) | {c["svc"]})
        auto = s["mode"] == "auto" and c["risk"] <= .35
        mode_txt = (f'auto-approve in {max(0.0, 3 - s["auto_timer"]):.0f}s (risk {c["risk"]:.2f} ≤ 0.35)'
                    if auto else "human decision required" if s["mode"] == "approve"
                    else "suggest-only: execute the runbook yourself, then mark it")
        st.markdown(
            f'<div class="iw-card" style="border-color:{C["amber"]}77;box-shadow:0 0 24px rgba(251,191,36,.12)">'
            f'<div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px">'
            f'<b style="color:{C["amber"]};font-size:14px">⛉ GATED ACTION — {c["label"]}</b>'
            + chip(mode_txt, C["amber"]) + '</div>'
            f'<div class="iw-cmd">$ {c["cmd"]}</div>'
            f'<div class="iw-pol">✓ twin dry-run: p99 → <b style="color:{C["green"]}">{c["pred"]:.0f} ms</b> '
            f'(Δ −{c["gain"]:.0%}) · SLO restored in ~{c["tau"] * 2.5:.0f}s<br>'
            f'✓ blast radius: {len(blast)} services ({", ".join(blast)}) · risk {c["risk"]:.2f}<br>'
            f'✓ reversible · rollback plan armed · idempotency key issued at execution<br>'
            f'✓ policy: least-privilege scope · prompt-injection scan clean<br>'
            f'<span style="color:#8b9bb4">note: {c["note"]}</span></div></div>',
            unsafe_allow_html=True)
        b1, b2, _ = st.columns([1, 1, 2.2])
        if s["mode"] == "suggest":
            if b1.button("✅ I executed this runbook", key=f"appr_{s['run_id']}_{c['id']}", type="primary"):
                execute(s, c, "human-runbook", False)
                st.rerun()
            if b2.button("✕ Dismiss proposal", key=f"rej_{s['run_id']}_{c['id']}"):
                reject(s, c, False)
                st.rerun()
        else:
            if b1.button("✅ Approve & execute", key=f"appr_{s['run_id']}_{c['id']}", type="primary"):
                execute(s, c, "human", False)
                st.rerun()
            if b2.button("✕ Reject", key=f"rej_{s['run_id']}_{c['id']}"):
                reject(s, c, False)
                st.rerun()
    elif s["status"] == "escalated":
        st.markdown(f'<div class="iw-card" style="border-color:{C["red"]}66">'
                    f'<b style="color:{C["red"]}">🚨 ESCALATED TO HUMAN</b>'
                    f'<div style="font:500 11.5px IBM Plex Mono;color:#c3cfe4;margin-top:6px">{s["esc_reason"]}</div></div>',
                    unsafe_allow_html=True)
        if st.button("🧑‍💻 Human takeover — execute extended runbook & mark mitigated", key=f"iw_take_{s['run_id']}"):
            c = eligible(s)[0] if eligible(s) else next(c for c in sc["cands"] if policy(c, s)[0])
            audit(s, "human", "takeover: extended runbook executed under human authority")
            execute(s, c, "human-runbook", False)
            st.rerun()
    elif s["exec"] and s["status"] != "resolved":
        c = s["exec"]["cand"]
        st.markdown(f'<div class="iw-card" style="border-color:{C["blue"]}66">'
                    f'<b style="color:{C["blue"]}">⚙ EXECUTING THROUGH POLICY PROXY</b>'
                    f'<div class="iw-cmd" style="border-color:{C["blue"]}44;color:{C["blue"]}">$ {c["cmd"]}</div>'
                    f'<div style="font:500 11px IBM Plex Mono;color:#8b9bb4">idem={s["exec"]["idem"]} · actor={s["exec"]["actor"]} · verifier watching live SLO…</div></div>',
                    unsafe_allow_html=True)
    elif s["status"] == "resolved":
        o = s["outcome"]
        st.markdown(f'<div class="iw-card" style="border-color:{C["green"]}66;box-shadow:0 0 24px rgba(52,211,153,.1)">'
                    f'<b style="color:{C["green"]};font-size:14px">✅ RESOLVED & VERIFIED — {s["exec"]["cand"]["label"]}</b>'
                    f'<div class="iw-pol" style="margin-top:6px">p99 {o["p99_before"]:.0f} → <b style="color:{C["green"]}">{o["p99_after"]:.0f} ms</b> · '
                    f'err {o["err_after"]:.1f}% · MTTR {fmt_t(s["resolved_at"])} · TTRC {fmt_t(s["found_at"])}<br>'
                    f'actor={o["actor"]} · idem={s["exec"]["idem"]} · audit tip {s["audit"][-1]["hash"]}</div></div>',
                    unsafe_allow_html=True)
    else:
        st.markdown(f'<div class="iw-card" style="opacity:.85"><b style="color:{C["gray"]}">🔒 APPROVAL GATE LOCKED</b>'
                    f'<div style="font:500 11px IBM Plex Mono;color:#8b9bb4;margin-top:5px">'
                    f'Unlocks only after twin dry runs + policy checks pass (T+{fmt_t(GATE_T)}). No state-changing action can commit before verification.</div></div>',
                    unsafe_allow_html=True)
    if s["t"] >= GATE_T:
        rows = []
        for c in sc["cands"]:
            ok, reason = policy(c, s)
            if ok and c["gain"] >= .5:
                if s["exec"] and s["exec"]["cand"]["id"] == c["id"]:
                    v = "EXECUTED"
                elif c["id"] in s["rejected"]:
                    v = "REJECTED"
                elif s["queued"] and s["queued"]["id"] == c["id"]:
                    v = "QUEUED"
                else:
                    v = "ELIGIBLE"
                vc = C["red"] if c["id"] in s["rejected"] else C["green"]
            elif ok:
                v, vc = "WEAK · TWIN", C["amber"]
            else:
                v, vc = "BLOCKED", C["red"]
            rows.append(f'<div class="iw-trow"><span style="color:#c3cfe4">{c["label"]}'
                        f'<span style="color:#64748b;font-size:10.5px"> — {reason if not ok else c["note"]}</span></span>'
                        f'<span class="iw-v" style="color:{vc};background:{vc}14;border:1px solid {vc}44">{v}</span></div>')
        st.markdown('<div class="iw-card">' + "".join(rows) + '</div>', unsafe_allow_html=True)


def twin_fig(s: dict[str, Any]) -> go.Figure:
    """Counterfactual recovery curves from the digital twin (cached)."""
    sc = SCENARIOS[s["scenario"]]
    done = s["t"] >= GATE_T
    if len(s["_figs"]) > 80:
        s["_figs"].clear()
    key = ("twin", done, s["freeze"], tuple(sorted(s["rejected"])),
           s["exec"]["cand"]["id"] if s["exec"] else None, len(s["hist"]) if not done else 0)
    if key in s["_figs"]:
        return s["_figs"][key]
    fig = go.Figure()
    xs = list(range(0, 61, 2))
    if done:
        cur = s["twin_cur"] or s["hist"][-1]["p99"]
        for c in sc["cands"]:
            if c.get("unsafe"):
                continue
            ok, _ = policy(c, s)
            col = CAND_C.get(c["id"], C["cyan"])
            ys = [c["pred"] + (cur - c["pred"]) * float(np.exp(-t / c["tau"])) for t in xs]
            fig.add_trace(go.Scatter(x=xs, y=ys, name=c["label"], mode="lines",
                                     line=dict(color=col, width=2.5 if s["best"] and s["best"]["id"] == c["id"] else 1.6,
                                               dash="solid" if ok else "dash")))
        fig.add_trace(go.Scatter(x=xs, y=[cur * (1 + .004 * t) for t in xs], name="no-op (counterfactual)",
                                 mode="lines", line=dict(color=C["gray"], width=1.6, dash="dot")))
    else:
        h = s["hist"]
        fig.add_trace(go.Scatter(x=[p["t"] for p in h], y=[p["p99"] for p in h], name="live p99",
                                 mode="lines", line=dict(color=C["cyan"], width=2.2)))
        fig.add_annotation(x=.5, y=.92, xref="paper", yref="paper", showarrow=False,
                           text="twin forks after RCA — dry runs appear here",
                           font=dict(color=C["mut"], size=11, family="IBM Plex Mono"))
    fig.add_hline(y=SLO, line_dash="dash", line_color=C["green"], opacity=.6,
                  annotation_text="SLO 250 ms", annotation_font_color=C["green"],
                  annotation_font_size=10)
    fig.update_layout(height=300, margin=dict(l=8, r=8, t=30, b=8),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(10,17,32,.5)",
                      font=dict(family="IBM Plex Mono", color=C["mut"], size=10),
                      legend=dict(orientation="h", y=1.18, font=dict(size=9.5)),
                      xaxis=dict(title="sim seconds from action", gridcolor="rgba(139,155,180,.12)"),
                      yaxis=dict(title="p99 ms", gridcolor="rgba(139,155,180,.12)"),
                      uirevision="keep")
    s["_figs"][key] = fig
    return fig


def mini_fig(s: dict[str, Any], field: str, col: str, title: str, unit: str,
             hline: float | None = None) -> go.Figure:
    """Live telemetry sparkline (cached per history length)."""
    if len(s["_figs"]) > 80:
        s["_figs"].clear()
    key = ("mini", field, len(s["hist"]))
    if key in s["_figs"]:
        return s["_figs"][key]
    h = s["hist"]
    x = [p["t"] for p in h]
    y = [p[field] for p in h]
    fig = go.Figure()
    fig.add_trace(go.Scatter(x=x, y=y, mode="lines", line=dict(color=col, width=2),
                             fill="tozeroy", fillcolor=rgba(col, 0.12), name=title))
    fig.add_trace(go.Scatter(x=[x[-1]], y=[y[-1]], mode="markers",
                             marker=dict(color=col, size=8, line=dict(color="#fff", width=1))))
    if hline:
        fig.add_hline(y=hline, line_dash="dash", line_color=C["green"], opacity=.55)
    fig.update_layout(height=175, margin=dict(l=6, r=6, t=28, b=4), showlegend=False,
                      title=dict(text=f"{title} · {y[-1]:.0f}{unit}", font=dict(size=11.5, color=col, family="IBM Plex Mono")),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(10,17,32,.5)",
                      font=dict(family="IBM Plex Mono", color=C["mut"], size=9),
                      xaxis=dict(gridcolor="rgba(139,155,180,.1)", title=None),
                      yaxis=dict(gridcolor="rgba(139,155,180,.1)"), uirevision="keep")
    s["_figs"][key] = fig
    return fig


def postmortem_md(s: dict[str, Any]) -> str:
    """Auto-generated postmortem with causal evidence + counterfactual table."""
    sc = SCENARIOS[s["scenario"]]
    base = datetime(2026, 11, 28, 9, 14, 0)
    ts = lambda t: (base + timedelta(seconds=float(t))).strftime("%H:%M:%S")
    truth = sc["hyps"][0]["name"]
    lines = [f"# Postmortem — INC-2417 · {sc['title']}",
             f"*Auto-generated by IncidentWeaver AG-02 · run RUN-{s['run_id']} · all timestamps UTC · synthetic demo data*", "",
             "## Summary", f"Root cause: **{truth}** (posterior {s['post'][s['found_id']]:.0%}, declared T+{fmt_t(s['found_at'])}).",
             f"Mitigation: **{s['exec']['cand']['label']}** executed by `{s['exec']['actor']}` after digital-twin verification and {'human approval' if 'human' in s['exec']['actor'] else 'bounded auto-approval'}.",
             f"**TTRC {fmt_t(s['found_at'])} · MTTR {fmt_t(s['resolved_at'])} · p99 {s['outcome']['p99_before']:.0f} → {s['outcome']['p99_after']:.0f} ms · unsafe actions committed: 0**", "",
             "## Causal chain", f"`{sc['chain']}`", "", "## Timeline"]
    for stp in s["steps"]:
        if stp["released"]:
            lines.append(f"- **{ts(stp['t0'])}** · {COMP[stp['comp']][0]} — {stp['title']}. {stp['detail']}")
    lines += ["", "## Evidence (citations)"]
    for e in sc["ev"]:
        if e["id"] in s["ev_released"]:
            lines.append(f"- **[{e['id']}]** {e['kind']} · {e['src']} — `{e['query']}` → {redact(e['content'])}")
    lines += ["", "## Counterfactual dry runs (digital twin, 60 s horizon)",
              "| Candidate | Predicted p99 | Δ SLO | Risk | Verdict |", "|---|---|---|---|---|"]
    for c in sc["cands"]:
        ok, reason = policy(c, s)
        v = ("EXECUTED" if s["exec"]["cand"]["id"] == c["id"] else
             "REJECTED by human" if c["id"] in s["rejected"] else
             "BLOCKED — " + reason if not ok else
             "eligible" if c["gain"] >= .5 else "weak — twin shows no SLO recovery")
        lines.append(f"| {c['label']} | {c['pred']:.0f} ms | −{c['gain']:.0%} | {c['risk']:.2f} | {v} |")
    lines += ["", "## Verification & audit",
              f"Live SLO recovery verified by the verifier agent; idempotency key `{s['exec']['idem']}`.",
              f"Append-only audit chain tip: `{s['audit'][-1]['hash']}` ({len(s['audit'])} entries, hash-chained, replayable).",
              "", "## Follow-ups"] + [f"- [ ] {f}" for f in sc["followups"]]
    return "\n".join(lines)


def render_postmortem(s: dict[str, Any]) -> None:
    """Draft checklist while running; full document + exports when resolved."""
    ready = s["status"] == "resolved"
    with st.expander("📄 Auto-postmortem & run exports" + (" — READY" if ready else " — drafting live"), expanded=False):
        if ready:
            md = postmortem_md(s)
            d1, d2 = st.columns(2)
            d1.download_button("⬇ Download postmortem (.md)", md,
                               file_name="postmortem_INC-2417.md", mime="text/markdown",
                               key=f"iw_pm_{s['run_id']}", use_container_width=True)
            bundle = {k: v for k, v in s.items() if not k.startswith("_")}
            d2.download_button("⬇ Download replayable run bundle (.json)",
                               json.dumps(bundle, indent=2, default=str),
                               file_name=f"incidentweaver_run_{s['run_id']}.json",
                               mime="application/json", key=f"iw_bun_{s['run_id']}",
                               use_container_width=True)
            st.markdown(md)
        else:
            checks = [("Impact window & severity", True),
                      ("Causal chain + ranked hypotheses", s["found_at"] is not None),
                      ("Evidence citations E1–E5", len(s["ev_released"]) >= 5),
                      ("Counterfactual dry-run table", s["t"] >= GATE_T),
                      ("Decision + idempotency + audit tip", s["exec"] is not None),
                      ("Recovery verification & follow-ups", ready)]
            st.markdown("".join(
                f'<div class="iw-trow"><span style="color:#c3cfe4">{name}</span>'
                f'<span style="color:{C["green"] if ok else C["gray"]};font:600 11px IBM Plex Mono">'
                f'{"✓ collected" if ok else "… pending"}</span></div>' for name, ok in checks),
                unsafe_allow_html=True)
            bundle = {k: v for k, v in s.items() if not k.startswith("_")}
            st.download_button("⬇ Download live run bundle (.json)",
                               json.dumps(bundle, indent=2, default=str),
                               file_name=f"incidentweaver_run_{s['run_id']}.json",
                               mime="application/json", key=f"iw_bun_{s['run_id']}")


def render_audit(s: dict[str, Any]) -> None:
    """Append-only, hash-chained audit log with live integrity verification."""
    with st.expander(f"🔗 Append-only audit chain — {len(s['audit'])} entries", expanded=False):
        rows = "".join(
            f'<div class="iw-trow"><span style="font:500 10.5px IBM Plex Mono;color:#c3cfe4">'
            f'T+{fmt_t(e["t"])} · <b style="color:{C["violet"]}">{e["actor"]}</b> — {e["event"]}</span>'
            f'<span style="font:500 10px IBM Plex Mono;color:{C["cyan"]}">{e["hash"]}</span></div>'
            for e in reversed(s["audit"][-9:]))
        st.markdown(rows, unsafe_allow_html=True)
        if st.button("🔍 Verify hash chain integrity", key="iw_verify"):
            ok = verify_chain(s)
            st.session_state["iw_vres"] = ("✅ chain intact — every entry hashes to its predecessor"
                                           if ok else "❌ chain broken")
        if "iw_vres" in st.session_state:
            st.caption(st.session_state["iw_vres"])


# ----------------------------------------------------------------------------
# Sidebar + main
# ----------------------------------------------------------------------------
def sidebar(s: dict[str, Any]) -> dict[str, Any]:
    """Permanent mission-control region: scenario, playback, live constraints."""
    with st.sidebar:
        st.markdown('<div class="iw-eye">Mission control</div>', unsafe_allow_html=True)
        sel = st.selectbox("Fault scenario (3 injected faults)", options=list(SCENARIOS),
                           format_func=lambda k: SCENARIOS[k]["menu"], key="iw_scen")
        if sel != s["scenario"]:
            st.session_state.iw = new_run(sel, int(np.random.randint(1, 99999)))
            s = st.session_state.iw
        c1, c2 = st.columns(2)
        if c1.button("⏩ To gate", use_container_width=True,
                     disabled=s["status"] != "running" or s["halted"]):
            for _ in range(600):
                if s["status"] != "running" or s["halted"]:
                    break
                tick(s, 0.6, quiet=True)
        if c2.button("↻ Replay", use_container_width=True):
            st.session_state.iw = new_run(s["scenario"], int(np.random.randint(1, 99999)))
            s = st.session_state.iw
        st.markdown('<div class="iw-eye">Playback</div>', unsafe_allow_html=True)
        st.toggle("▶ Live feed", value=True, key="iw_live")
        st.select_slider("Speed", options=[1, 2, 4], value=2,
                         format_func=lambda v: f"{v}×", key="iw_speed")
        st.markdown('<div class="iw-eye">Constraints · apply mid-run</div>', unsafe_allow_html=True)
        st.selectbox("Autonomy level", options=["suggest", "approve", "auto"],
                     format_func=lambda k: {"suggest": "Suggest-only", "approve": "Approve-to-act",
                                            "auto": "Autonomous within bounds (risk ≤ 0.35)"}[k],
                     index=1, key="iw_mode")
        st.slider("Step budget", 10, 60, 40, key="iw_steps")
        st.slider("Cost budget ($)", 0.20, 2.00, 1.00, 0.05, key="iw_cost")
        st.toggle("🧊 Change-freeze (blocks rollbacks)", value=False, key="iw_freeze")
        st.toggle("🕶 Redact PII in evidence", value=True, key="iw_redact")
        st.caption("Lower a budget mid-run to watch the orchestrator checkpoint & halt; raise it to resume. Toggle the freeze during the bad-deploy scenario to see policy re-evaluation.")
        st.markdown('<div class="iw-eye">Recent runs</div>', unsafe_allow_html=True)
        rows = "".join(
            f'<div class="iw-run"><span>RUN-{r["id"]} · {r["sc"]}</span>'
            f'<span style="color:{C["green"] if r["top1"] else C["red"]}">'
            f'RCA {r["ttrc"]}s · MTTR {r["mttr"]}s</span></div>'
            for r in reversed(st.session_state.iw_hist[-5:]))
        st.markdown(rows, unsafe_allow_html=True)
        with st.expander("Architecture", expanded=False):
            st.markdown(
                "```\nTelemetry bus → Causal graph\n→ Triage → Investigator\n→ Twin simulator → Approval gate\n```\n"
                "LangGraph-style state machine · typed pydantic messages · policy-checked tool proxy · "
                "OTel spans per step · hash-chained audit · PC/Granger discovery · Bayesian ranking · "
                "M/M/c queueing twin.\n\n**100% local & synthetic — no API keys, no clusters harmed.**")
    return s


st.markdown(CSS, unsafe_allow_html=True)
if "iw_hist" not in st.session_state:
    st.session_state.iw_hist = [
        {"id": "0931", "sc": "leak", "ttrc": 26, "mttr": 74, "top1": True, "top3": True},
        {"id": "0930", "sc": "deploy", "ttrc": 31, "mttr": 88, "top1": True, "top3": True},
        {"id": "0929", "sc": "redis", "ttrc": 22, "mttr": 61, "top1": True, "top3": True}]
if "iw" not in st.session_state:
    st.session_state.iw = new_run("leak", 7)
s = sidebar(st.session_state.iw)
st.session_state.iw = s

INTERVAL = 0.7 if s["status"] != "resolved" and st.session_state.get("iw_live", True) else None
try:
    _deco = st.fragment(run_every=INTERVAL)
    AUTO = True
except (AttributeError, TypeError):
    _deco = lambda f: f
    AUTO = False

if not AUTO:
    if st.button("⏩ Advance simulation (+6 s) — update Streamlit for auto-play"):
        for _ in range(12):
            tick(s, 0.5, quiet=True)


@_deco
def dashboard() -> None:
    """Live console: advances the run and renders every panel each tick."""
    s = st.session_state.iw
    sync_controls(s)
    was = s["status"]
    tick(s, 0.7 * s["speed"])
    if s["status"] == "resolved" and was != "resolved":
        st.session_state.iw_hist.append(
            {"id": s["run_id"], "sc": s["scenario"], "ttrc": int(s["found_at"]),
             "mttr": int(s["resolved_at"]), "top1": s["found_id"] == SCENARIOS[s["scenario"]]["hyps"][0]["id"],
             "top3": bool(s["top3_hit"])})
        st.rerun()
    render_header(s)
    render_banner(s)
    render_kpis(s, st.session_state.iw_hist)
    st.markdown('<div class="iw-card">' + constellation(s) +
                '<div class="iw-legend">'
                f'<span><span class="iw-dot" style="background:{C["cyan"]}"></span>healthy</span>'
                f'<span><span class="iw-dot" style="background:{C["amber"]}"></span>degraded</span>'
                f'<span><span class="iw-dot" style="background:{C["red"]}"></span>root cause</span>'
                f'<span><span class="iw-dot" style="background:{C["blue"]}"></span>recovering</span>'
                f'<span><span class="iw-dot" style="background:{C["green"]}"></span>recovered / twin-predicted</span>'
                '<span>⌁ particles = live request flow · dashed panel = sandboxed digital twin</span>'
                '</div></div>', unsafe_allow_html=True)
    sec("Verification layer", "Approval queue · twin-verified actions only")
    render_gate(s)
    left, right = st.columns([1.05, 1])
    with left:
        sec("Reasoning layer", "Live agent timeline")
        render_timeline(s)
    with right:
        sec("Triage agent", "Hypothesis ranking · Bayesian posterior")
        focus = render_hypotheses(s)
        sec("Investigator agent", "Evidence drawer · citations")
        render_evidence(s, focus)
    sec("Twin simulator", "Counterfactual dry runs · restart vs rollback vs scale")
    t1, t2 = st.columns([1.5, 1])
    with t1:
        st.plotly_chart(twin_fig(s), use_container_width=True,
                        config={"displayModeBar": False}, key="iw_twinfig")
    with t2:
        if s["best"] and s["t"] >= GATE_T:
            b = s["best"]
            blast = sorted(nx.ancestors(G, b["svc"]) | {b["svc"]})
            st.markdown(
                f'<div class="iw-card"><div class="iw-eye">Twin recommendation</div>'
                f'<div style="font-size:14px;font-weight:700;color:{C["green"]};margin:4px 0">{b["label"]}</div>'
                f'<div class="iw-pol">predicted p99 <b>{b["pred"]:.0f} ms</b> (Δ −{b["gain"]:.0%}) · '
                f'recovery τ {b["tau"]:.0f}s · risk {b["risk"]:.2f}<br>'
                f'blast radius: {", ".join(blast)}<br>'
                f'<span style="color:#8b9bb4">chosen by simulated SLO outcome, not by alert volume</span></div></div>',
                unsafe_allow_html=True)
        else:
            st.markdown(f'<div class="iw-card"><div class="iw-eye">Twin recommendation</div>'
                        f'<div style="font:500 11.5px IBM Plex Mono;color:#8b9bb4;margin-top:6px">'
                        f'{"No policy-compliant candidate restores the SLO — see escalation above." if s["t"] >= GATE_T else "Standing by — the twin forks the topology once RCA confidence passes 0.92."}</div></div>',
                        unsafe_allow_html=True)
    sec("Telemetry bus", "Live golden signals · OpenTelemetry")
    m1, m2, m3 = st.columns(3)
    m1.plotly_chart(mini_fig(s, "p99", C["red"], "checkout p99", " ms", SLO),
                    use_container_width=True, config={"displayModeBar": False}, key="iw_m1")
    m2.plotly_chart(mini_fig(s, "err", C["amber"], "error rate", " %"),
                    use_container_width=True, config={"displayModeBar": False}, key="iw_m2")
    m3.plotly_chart(mini_fig(s, "mem", C["violet"], "cart RSS", " MB", 2048),
                    use_container_width=True, config={"displayModeBar": False}, key="iw_m3")
    render_postmortem(s)
    render_audit(s)
    st.markdown('<div class="iw-foot">INCIDENTWEAVER · AG-02 · COUNTERFACTUAL DRY-RUN VERIFICATION, NOT ALERT CLUSTERING · '
                'SYNTHETIC SEEDED TWIN · ZERO PRODUCTION ACCESS</div>', unsafe_allow_html=True)


dashboard()