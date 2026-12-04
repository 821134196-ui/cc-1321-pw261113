#!/usr/bin/env python3
"""Generate the incident sample: one JSON message per line, in arrival order.

The sample is deliberately adversarial. Collector timestamps are skewed, an
emergency fault-window rule arrives after its window has already started, slow
collectors keep delivering hops stamped before the new rules took effect, and
disk pressure walks normal -> tight -> critical -> refuse. Request ids are
chosen so the deterministic whole-request sampler keeps and drops
representative requests; see sample/EXPECTED.md.
"""

import json
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "incident.jsonl")

lines = []


def emit(msg):
    lines.append(msg)


def manifest(requests):
    emit({"kind": "manifest", "arrived_ts": 1000.0, "requests": requests})


def pressure(arrived_ts, free_bytes):
    emit({"kind": "pressure", "ts": arrived_ts, "arrived_ts": arrived_ts,
          "free_bytes": free_bytes, "capacity_bytes": 100_000})


def req(request_id, service, path, ts, arrived_ts, offset_ms=None,
        linked=True, index=0):
    msg = {"kind": "request", "request_id": request_id, "service": service,
           "path": path, "ts": ts, "arrived_ts": arrived_ts,
           "body": {"q": service[:4]}}
    if linked:
        msg["trace_id"] = f"tr-{request_id}"
        msg["span_id"] = f"sp-{request_id}-{index}"
        msg["parent_span_id"] = (None if index == 0
                                 else f"sp-{request_id}-{index - 1}")
    if offset_ms is not None:
        msg["clock_offset_ms"] = offset_ms
    emit(msg)


def chain(request_id, path_services, path, races, arrived_ts, first_ts,
        step=1.0, offsets=None, linked=True):
    """Emit one hop per service, each 1s apart on the collector clock."""
    for i, svc in enumerate(path_services):
        ts = first_ts + i * step
        arrived = arrived_ts + i
        off = offsets[i] if offsets else None
        req(request_id, svc, path, round(ts, 3), round(arrived, 3),
            off, linked, i)


# -- baseline rules ----------------------------------------------------------
emit({"kind": "rules", "version": 1, "effective_ts": 1000.0,
      "arrived_ts": 1000.0,
      "rules": [{"rule_id": "base-sample", "service": None, "path": None,
                 "action": "sampled", "retention": "sampled",
                 "valid_from_ts": 1000.0, "valid_until_ts": 9999.0}]})

manifest([
    {"request_id": "req-alpha", "path": ["gateway", "auth", "checkout", "ledger"]},
    {"request_id": "req-bravo",
     "path": ["gateway", "auth", "checkout", "payments", "ledger"]},
    {"request_id": "req-charlie", "path": ["gateway", "auth", "checkout"]},
    {"request_id": "req-juliet",
     "path": ["gateway", "auth", "checkout", "payments", "ledger"]},
    {"request_id": "req-india", "path": ["gateway", "auth", "ledger"]},
    {"request_id": "req-romeo", "path": ["gateway", "auth", "payments", "ledger"]},
    {"request_id": "req-tango", "path": ["gateway", "auth", "checkout"]},
    {"request_id": "req-victor",
     "path": ["gateway", "auth", "checkout", "payments", "ledger", "audit"]},
    {"request_id": "req-uniform", "path": ["gateway", "auth", "ledger"]},
    {"request_id": "req-november",
     "path": ["gateway", "auth", "payments", "ledger"]},
    {"request_id": "req-papa", "path": ["gateway", "auth", "ledger"]},
])

# Healthy traffic under baseline sampling.
chain("req-alpha", ["gateway", "auth", "checkout", "ledger"], "/cart",
      races=None, arrived_ts=1005.0, first_ts=1005.0)
chain("req-bravo", ["gateway", "auth", "checkout", "payments", "ledger"],
      "/cart", races=None, arrived_ts=1010.0, first_ts=1010.0)
chain("req-charlie", ["gateway", "auth", "checkout"], "/cart",
      races=None, arrived_ts=1015.0, first_ts=1015.0)

# Incident request: in flight when the emergency rule arrives.
chain("req-juliet", ["gateway", "auth", "checkout"], "/pay",
      races=None, arrived_ts=1078.0, first_ts=1078.0)
emit({"kind": "fault_window", "start_ts": 1080.0, "end_ts": 1120.0,
      "arrived_ts": 1082.0, "service": None, "path": "/pay",
      "reason": "payments p99 38s"})
# Promoted by the late rule; the rest of its path lands pinned.
req("req-juliet", "payments", "/pay", 1083.0, 1083.0, index=3)
req("req-juliet", "ledger", "/pay", 1084.0, 1084.0, index=4)

# A duplicate of the v1 ruleset: idempotent, must not disturb ordering.
emit({"kind": "rules", "version": 1, "effective_ts": 1000.0,
      "arrived_ts": 1090.0,
      "rules": [{"rule_id": "base-sample", "service": None, "path": None,
                 "action": "sampled", "retention": "sampled",
                 "valid_from_ts": 1000.0, "valid_until_ts": 9999.0}]})

# A versioned rule that arrives after its effective time, adding a pin for
# ledger /reconcile work.
emit({"kind": "rules", "version": 2, "effective_ts": 1090.0,
      "arrived_ts": 1094.0,
      "rules": [{"rule_id": "inc-reconcile", "service": "ledger",
                 "path": "/reconcile", "action": "coupled",
                 "retention": "full", "valid_from_ts": 1090.0,
                 "valid_until_ts": 1180.0}]})

# Lagging collector A: hardware clock behind ~18s; all hops arrive only after
# the newer ruleset is effective. They link hard, but they are stale.
chain("req-india", ["gateway", "auth", "ledger"], "/audit",
      races=None, arrived_ts=1095.0, first_ts=1070.0,
      offsets=[18.5, 18.5, 18.5])

# Lagging collector B: no span ids, and its offsets leave a gap larger than
# tolerance even after correction. It is both stale and unverifiable by time.
chain("req-romeo", ["gateway", "auth", "payments"], "/audit",
      races=None, arrived_ts=1098.0, first_ts=1075.0, step=3.5,
      offsets=[-1.0, 1.5, 0.0], linked=False)

# A request sampled out under baseline, then rescued -- partially -- by a rule
# that arrives late. Its first hops are already gone; the pin can only protect
# what remains, so the request stays partial, not stitched.
chain("req-november", ["gateway", "auth"], "/refund",
      races=None, arrived_ts=1100.0, first_ts=1100.0)
emit({"kind": "rules", "version": 3, "effective_ts": 1101.0,
      "arrived_ts": 1103.0,
      "rules": [{"rule_id": "inc-late-rescue", "service": None, "path": "/refund",
                 "request_id": "req-november", "action": "coupled",
                 "retention": "full", "valid_from_ts": 1101.0,
                 "valid_until_ts": 1180.0}]})
req("req-november", "payments", "/refund", 1104.0, 1104.0, index=2)
req("req-november", "ledger", "/refund", 1105.0, 1105.0, index=3)

# Disk pressure begins.
pressure(1110.0, 20_000)   # tight: compress, still baseline sample
chain("req-tango", ["gateway", "auth", "checkout"], "/cart",
      races=None, arrived_ts=1112.0, first_ts=1112.0)

chain("req-victor", ["gateway", "auth", "checkout"], "/pay",
      races=None, arrived_ts=1109.0, first_ts=1109.0)
pressure(1113.0, 6_000)    # critical: floor sample
req("req-victor", "payments", "/pay", 1114.0, 1114.0, index=3)
req("req-victor", "ledger", "/pay", 1115.0, 1115.0, index=4)
# Under floor sampling one request out of ten survives whole; this is one.
chain("req-papa", ["gateway", "auth", "ledger"], "/audit",
      races=None, arrived_ts=1114.5, first_ts=1114.5, step=0.5)
pressure(1116.0, 1_500)    # refuse: only pinned draws on the reserve
req("req-victor", "audit", "/pay", 1117.0, 1117.0, index=5)

# A request first seen while refusing: no records at all, recorded as missing.
req("req-uniform", "gateway", "/cart", 1118.0, 1118.0, index=0)

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8") as fh:
    for msg in lines:
        fh.write(json.dumps(msg, sort_keys=True, separators=(",", ":")) + "\n")
print(f"wrote {len(lines)} lines to {OUT}")
