#!/usr/bin/env python3
"""Trace proxy: keep one request's whole path through every service.

During an incident you need *one* request whose path through all services is
recoverable from disk. Sampling, disk pressure, late-arriving rules and a
skewed collector clock all conspire against that. Every decision the proxy
makes about what to keep is written into a retentions ledger with an explicit
time range. A request that was dropped is never inferred to have succeeded;
it is reported missing, with the reason.

Rules are coupled (BLP-style): once a matching request is in flight the proxy
pins it and keeps every following hop at full retention until the pin
deadline. Floor sampling is independent per request, so a pin is the only
thing that outranks it. Sampling chooses whole requests, never single hops,
because a sample that keeps half a path cannot be stitched.

Disk pressure is answered in order: compress (tight), sample down (critical),
and finally refuse. A small reserve lets a pinned request still write while
the disk is refusing everything else; when the reserve is gone, even a pin is
refused and the ledger says so.

Wire input, one JSON object per line, in arrival order:

  {"kind":"rules",
   "version": 2,               # monotonic; duplicates are ignored idempotently
   "effective_ts": 1080.0,     # collector time the ruleset takes effect
   "arrived_ts": 1090.0,       # when this line reached the proxy (late by 10s)
   "rules":[{"rule_id":"inc-payments", "service":"payments", "path":"/pay",
             "action":"coupled", "retention":"full",
             "valid_from_ts":1080.0, "valid_until_ts":1120.0}]}

  {"kind":"request",
   "request_id":"req-juliet",  # client-assigned, stable across every hop
   "service":"gateway", "path":"/pay",
   "ts":1055.0,                # collector clock (may be skewed)
   "clock_offset_ms":0,        # optional per-hop skew estimate
   "trace_id":"tr-juliet", "span_id":"sp-1", "parent_span_id":null,
   "arrived_ts":1055.0, "body":{"...": "..."}}

  {"kind":"fault_window", "start_ts":1080.0, "end_ts":1120.0,
   "service":"payments", "path":"/pay", "reason":"payments p99",
   "arrived_ts":1090.0}

  {"kind":"pressure", "ts":1098.0, "free_bytes":1500, "capacity_bytes":100000}

  {"kind":"manifest",
   "requests":[{"request_id":"req-juliet",
                "path":["gateway","auth","checkout","payments","ledger"]}]}

The manifest is client-side truth: which requests were issued and which
services each should touch. Without it, "no rows on disk" is indistinguishable
from "the request never happened". With it, replay distinguishes a dropped
request from one that was never recorded, and compares the recorded path with
the path that was supposed to occur.
"""

import argparse
import gzip
import hashlib
import json
import os
import sys
import time

DEFAULT_CLOCK_TOLERANCE_MS = 2_000
CHECKPOINT_HOP = 4          # flush a pinned request's progress every N hops

# ---------------------------------------------------------------------------
# Retentions ledger
# ---------------------------------------------------------------------------


class Ledger:
    """Append-only record of every retention decision and its time range.

    Each entry answers: *for which window of collector time was this retention
    in force?* That is what lets a later reader classify a request that
    produced no records: refused, sampled away, stale, or never present.
    """

    def __init__(self, path=None):
        self.path = path
        self._fh = open(path, "a", encoding="utf-8") if path else None

    def write(self, kind, **fields):
        rec = {"ledger_kind": kind, "wall_ts": time.time()}
        rec.update(fields)
        line = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        if self._fh:
            self._fh.write(line + "\n")
            self._fh.flush()
            os.fsync(self._fh.fileno())
        return rec

    def rule_activation(self, version, effective_ts, source, late_by_ms,
                        superseded_versions, rules):
        return self.write("rule_activation", version=version,
                          effective_ts=effective_ts, source=source,
                          late_by_ms=late_by_ms,
                          superseded_versions=list(superseded_versions),
                          rules=rules)

    def retention(self, request_id, decision, service=None, hop=None,
                  from_ts=None, to_ts=None, reason=None, rule_id=None,
                  scope=None):
        return self.write("retention", request_id=request_id,
                          service=service, hop=hop, decision=decision,
                          from_ts=from_ts, to_ts=to_ts, reason=reason,
                          rule_id=rule_id, scope=scope)

    def gap(self, request_id, service=None, hop=None, reason=None,
            from_ts=None, to_ts=None, scope=None):
        return self.write("gap", request_id=request_id, service=service,
                          hop=hop, reason=reason, from_ts=from_ts,
                          to_ts=to_ts, scope=scope)

    def close(self):
        if self._fh:
            self._fh.close()
            self._fh = None


# ---------------------------------------------------------------------------
# Rules: version ordering, late arrival, stale data
# ---------------------------------------------------------------------------


def _within(rule, ts):
    return (rule.get("valid_from_ts", float("-inf")) <= ts
            <= rule.get("valid_until_ts", float("inf")))


def _overlaps(rule, first_ts, last_ts):
    return (rule.get("valid_from_ts", float("-inf")) <= last_ts
            and rule.get("valid_until_ts", float("inf")) >= first_ts)


def _make_rule(msg, default_id):
    vf = msg.get("valid_from_ts", msg.get("start_ts"))
    vu = msg.get("valid_until_ts", msg.get("end_ts"))
    return {"rule_id": msg.get("rule_id", default_id),
            "service": msg.get("service"),
            "path": msg.get("path"),
            "request_id": msg.get("request_id"),
            "action": msg.get("action", "coupled"),
            "retention": msg.get("retention", "full"),
            "valid_from_ts": float("-inf") if vf is None else float(vf),
            "valid_until_ts": float("inf") if vu is None else float(vu)}


class RuleSet:
    """Rules are ordered by effective_ts, not arrival.

    A late ruleset still governs the window it was meant for: it is activated
    retroactively, and any request already in flight that it pins is promoted
    (the ledger records the promotion). But it must not rewrite history either:
    records already written keep the decision they had, and data still arriving
    stamped below the newest effective_ts is flagged stale, never read as if
    the newer rules had covered it.
    """

    def __init__(self, ledger):
        self.ledger = ledger
        self.activations = []       # {version, effective_ts, rules, source}
        self.fault_windows = []     # additive coupled rules
        self.version = 0
        self.effective_ts = float("-inf")

    def apply_rules(self, msg, arrived_ts):
        version = int(msg["version"])
        eff = float(msg["effective_ts"])
        late = max(0.0, (arrived_ts - eff) * 1000.0) \
            if arrived_ts is not None else None
        if version <= self.version:
            self.ledger.write("rule_ignored_duplicate", version=version,
                              current_version=self.version,
                              effective_ts=eff)
            return False
        act = {"version": version, "effective_ts": eff,
               "rules": [_make_rule(r, f"v{version}-{i}")
                         for i, r in enumerate(msg.get("rules") or [])],
               "source": "rules"}
        self.activations.append(act)
        self.version = version
        self.effective_ts = max(self.effective_ts, eff)
        self.ledger.rule_activation(
            version, eff, "rules", late,
            [a["version"] for a in self.activations[:-1]], act["rules"])
        return True

    def apply_fault_window(self, msg, arrived_ts):
        """An emergency rule may arrive after its window already started."""
        start, end = float(msg["start_ts"]), float(msg["end_ts"])
        late = max(0.0, (arrived_ts - start) * 1000.0) \
            if arrived_ts is not None else None
        rule = _make_rule(msg, "fault_window")
        rule["action"] = "coupled"
        rule["retention"] = "full"
        self.fault_windows.append(rule)
        self.effective_ts = max(self.effective_ts, start)
        self.ledger.rule_activation(self.version, start, "fault_window", late,
                                    [], [rule])
        return rule

    def rules_at(self, ts):
        """Versioned rules effective at ts, most recent activation winning."""
        best = None
        for a in self.activations:
            if a["effective_ts"] <= ts and (
                    best is None or a["effective_ts"] >= best["effective_ts"]):
                best = a          # later entry wins ties
        return [r for r in (best["rules"] if best else []) if _within(r, ts)]

    def active_fault_windows(self, ts):
        return [r for r in self.fault_windows if _within(r, ts)]

    def is_stale(self, ts):
        """True if an event stamped ts predates the newest effective ruleset."""
        return ts < self.effective_ts


# ---------------------------------------------------------------------------
# Segments and disk budget
# ---------------------------------------------------------------------------


class SegmentWriter:
    """One JSONL segment, plain or gzip. Segment open/close are ledger entries
    carrying the retention window and the bytes actually used."""

    def __init__(self, directory, index):
        self.dir = directory
        self.index = index
        self.fh = self.enc = self.path = None
        self.records = 0
        self.first_ts = self.last_ts = None
        self.mode = None
        self.level = None

    def open(self, mode="gz", level=6):
        self.mode = mode
        self.level = level if mode == "gz" else None
        ext = ".jsonl.gz" if mode == "gz" else ".jsonl"
        self.path = os.path.join(self.dir, f"segment-{self.index:04d}{ext}")
        os.makedirs(self.dir, exist_ok=True)
        if mode == "gz":
            self.fh = open(self.path, "wb")
            self.enc = gzip.GzipFile(fileobj=self.fh, mode="wb",
                                     compresslevel=level)
        else:
            self.fh = open(self.path, "wb")
            self.enc = self.fh

    def write(self, rec):
        if self.enc is None:
            raise RuntimeError("segment not open")
        line = json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n"
        self.enc.write(line.encode("utf-8"))
        self.records += 1
        ts = float(rec.get("ts", 0.0))
        self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
        self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)
        return len(line.encode("utf-8"))

    def close(self):
        if self.enc is not None:
            self.enc.close()
            if self.mode == "gz" and self.fh:
                self.fh.close()
            self.enc = self.fh = None

    def size_bytes(self):
        try:
            return os.path.getsize(self.path) if self.path else 0
        except OSError:
            return 0


class Budget:
    """Disk-pressure policy, ordered. Every branch has a retention window.

    normal   -> full content, uncompressed segment, baseline sample
    tight    -> full content, gzip-compressed segment, baseline sample
    critical -> floor sampling for new requests; pins still keep full
    refuse   -> no writes, except pins drawing on the reserve; else missing
    """

    def __init__(self, capacity_bytes, baseline_sample=0.5, floor_sample=0.1,
                 reserve_bytes=8_192):
        self.capacity = capacity_bytes
        self.baseline_sample = baseline_sample
        self.floor_sample = floor_sample
        self.reserve_bytes = reserve_bytes
        self.free_bytes = capacity_bytes
        self.mode = "normal"

    def set_free(self, free_bytes):
        prev = self.mode
        self.free_bytes = free_bytes
        self.mode = self.classify(free_bytes)
        return prev, self.mode

    def classify(self, free_bytes):
        c = self.capacity
        if free_bytes < 0.02 * c:
            return "refuse"
        if free_bytes < 0.10 * c:
            return "critical"
        if free_bytes < 0.25 * c:
            return "tight"
        return "normal"

    def sample_rate(self):
        if self.mode in ("normal", "tight"):
            return self.baseline_sample
        if self.mode == "critical":
            return self.floor_sample
        return 0.0

    def segment_shape(self):
        """(format, gzip level). Compression is the tight-disk answer before
        sampling and refusal."""
        if self.mode == "normal":
            return "plain", None
        return "gz", 9 if self.mode == "tight" else 6

    def sample_keep(self, request_id, rate):
        """Whole-request sampling, deterministic in request_id so replay is
        reproducible. A surviving sample keeps every hop and is stitchable;
        a dropped one leaves no orphan hops."""
        if rate >= 1.0:
            return True
        if rate <= 0.0:
            return False
        digest = hashlib.sha1(str(request_id).encode()).hexdigest()
        return int(digest[:8], 16) / float(0xFFFFFFFF) < rate


# ---------------------------------------------------------------------------
# Proxy
# ---------------------------------------------------------------------------


class RequestState:
    __slots__ = ("request_id", "first_ts", "last_ts", "hops_seen", "service",
                 "clock_offsets", "pinned", "pin_rule", "pin_deadline_ts",
                 "closed", "drop_reason", "sampled_hops", "paths_seen",
                 "sample_decision", "recorded_services", "dropped")

    def __init__(self, request_id, ts):
        self.request_id = request_id
        self.first_ts = ts
        self.last_ts = ts
        self.hops_seen = 0
        self.service = None
        self.clock_offsets = []
        self.pinned = False
        self.pin_rule = None
        self.pin_deadline_ts = None
        self.closed = False
        self.drop_reason = None
        self.sampled_hops = []
        self.paths_seen = []
        self.sample_decision = None
        self.recorded_services = []
        self.dropped = False


class Proxy:
    def __init__(self, out_dir, ledger, budget, pin_hold_ms=60_000,
                 max_segment_records=256, segment_mode=None):
        self.out_dir = out_dir
        self.ledger = ledger
        self.budget = budget
        self.pin_hold_ms = pin_hold_ms
        self.max_segment_records = max_segment_records
        self.segment_mode = segment_mode
        self.requests = {}
        self.rules = RuleSet(ledger)
        self.segment = None
        self.segment_index = 0
        self.manifest = {}
        self.stale_hops = 0
        self.reserve_used = 0
        self.segment_bytes = 0

    # -- segments ----------------------------------------------------------

    def _open_segment(self):
        if self.segment is not None:
            self._close_segment()
        mode, level = self.budget.segment_shape()
        if self.segment_mode:
            mode = self.segment_mode
            level = 6 if mode == "gz" else None
        seg = SegmentWriter(self.out_dir, self.segment_index)
        seg.open(mode, level or 6)
        self.segment = seg
        self.ledger.write("segment_open", segment_index=self.segment_index,
                          mode=mode, level=seg.level,
                          budget_mode=self.budget.mode,
                          from_ts=None, to_ts=None)

    def _ensure_segment(self):
        if self.segment is None \
                or self.segment.records >= self.max_segment_records:
            self._open_segment()
        return self.segment

    def _close_segment(self):
        seg = self.segment
        if seg is None:
            return
        seg.close()
        self.segment_bytes += seg.size_bytes()
        self.ledger.write("segment_close", segment_index=seg.index,
                          mode=seg.mode, level=seg.level,
                          records=seg.records, bytes=seg.size_bytes(),
                          from_ts=seg.first_ts, to_ts=seg.last_ts)
        self.segment_index += 1
        self.segment = None

    # -- ingest -----------------------------------------------------------

    def handle(self, msg, arrived_ts):
        kind = msg.get("kind")
        if kind == "rules":
            self._on_rules(msg, arrived_ts)
        elif kind == "pressure":
            self._on_pressure(msg, arrived_ts)
        elif kind == "fault_window":
            self._on_fault_window(msg, arrived_ts)
        elif kind == "manifest":
            self._on_manifest(msg, arrived_ts)
        elif kind == "request":
            self._on_request(msg)
        else:
            self.ledger.write("unknown_message", kind=kind,
                              body_keys=sorted(msg.keys()))

    def _on_rules(self, msg, arrived_ts):
        if self.rules.apply_rules(msg, arrived_ts):
            self._promote_in_flight(arrived_ts, "late_rule")

    def _on_fault_window(self, msg, arrived_ts):
        self.rules.apply_fault_window(msg, arrived_ts)
        self.ledger.write("fault_window", start_ts=float(msg["start_ts"]),
                          end_ts=float(msg["end_ts"]),
                          service=msg.get("service"), path=msg.get("path"),
                          reason=msg.get("reason"),
                          from_ts=float(msg["start_ts"]),
                          to_ts=float(msg["end_ts"]))
        self._promote_in_flight(arrived_ts, "fault_window_late")

    def _on_pressure(self, msg, arrived_ts):
        prev, cur = self.budget.set_free(float(msg["free_bytes"]))
        self.ledger.write("pressure", free_bytes=float(msg["free_bytes"]),
                          capacity_bytes=self.budget.capacity,
                          from_mode=prev, to_mode=cur,
                          from_ts=arrived_ts, to_ts=arrived_ts)
        if prev != cur:
            self.ledger.write("budget_transition", from_mode=prev,
                              to_mode=cur,
                              sample_rate=self.budget.sample_rate(),
                              floor_sample=self.budget.floor_sample,
                              compress=self.budget.segment_shape()[0],
                              from_ts=arrived_ts,
                              to_ts=None)
            if self.segment is not None:
                # Seal the segment so its recorded compression matches the
                # pressure window it actually served.
                self._close_segment()

    def _on_manifest(self, msg, arrived_ts):
        reqs = msg.get("requests")
        if reqs is None:
            reqs = [{"request_id": rid, "path": None}
                    for rid in msg.get("request_ids", [])]
        self.manifest = {r["request_id"]: r for r in reqs}
        self.ledger.write("manifest", requests=reqs, from_ts=arrived_ts,
                          to_ts=arrived_ts)

    def _promote_in_flight(self, now_ts, why):
        """A rule that arrives late still applies to requests still running."""
        for st in self.requests.values():
            if st.closed or st.pinned:
                continue
            rule = self._matching_coupled(st, now_ts, live=True)
            if rule is not None:
                self._pin(st, rule.get("rule_id") or "coupled", why)
                self.ledger.write(
                    "pin_promotion", request_id=st.request_id,
                    service=st.service, hops_seen=st.hops_seen,
                    rule_id=rule.get("rule_id"), reason=why,
                    from_ts=st.last_ts, to_ts=st.pin_deadline_ts)

    def _matching_coupled(self, st, at_ts, live=False):
        if st.service is None:
            return None
        candidates = []
        if live:
            candidates.extend(self.rules.active_fault_windows(at_ts))
            candidates.extend(self.rules.rules_at(at_ts))
        else:
            for rule in self.rules.fault_windows:
                if _overlaps(rule, st.first_ts, at_ts):
                    candidates.append(rule)
            candidates.extend(self.rules.rules_at(at_ts))
        for rule in candidates:
            if rule.get("action") != "coupled":
                continue
            if rule.get("service") not in (None, "*") \
                    and rule["service"] != st.service:
                continue
            if rule.get("request_id") not in (None, "*") \
                    and rule["request_id"] != st.request_id:
                continue
            if rule.get("path") not in (None, "*") and st.paths_seen \
                    and rule["path"] != st.paths_seen[-1]:
                continue
            return rule
        return None

    def _pin(self, st, rule_id, why, from_ts=None):
        st.pinned = True
        st.pin_rule = rule_id
        # The pin's window starts when it actually takes effect, not at the
        # request's first hop: earlier hops may have been sampled away before
        # the rule arrived, and a retention window that claimed them would be
        # false. This is the difference between "rescued mid-flight" and "was
        # always kept".
        pin_from = st.last_ts if from_ts is None else from_ts
        st.pin_deadline_ts = st.last_ts + self.pin_hold_ms / 1000.0
        self.ledger.retention(
            st.request_id, "keep_full", service=st.service,
            hop=st.hops_seen, from_ts=pin_from,
            to_ts=st.pin_deadline_ts, reason=f"coupled_pin:{why}",
            rule_id=rule_id, scope="request")

    def _decide_sample(self, rid, ts):
        """Sampling is decided once, at first sight, for the whole request.

        The decision and the window it applies to go into the ledger up front,
        so replay can say "this request was sampled out from T0 until pressure
        cleared" rather than merely noticing an absence of rows.
        """
        if self.budget.mode == "refuse":
            self.ledger.retention(rid, "refuse", from_ts=ts, to_ts=ts,
                                  reason="budget_refuse", scope="request")
            return "refuse"
        rate = self.budget.sample_rate()
        keep = self.budget.sample_keep(rid, rate)
        decision = "keep_full" if keep else "drop_sampled"
        reason = "baseline_sample" if self.budget.mode in ("normal", "tight") \
            else "floor_sample"
        self.ledger.retention(rid, decision, from_ts=ts, to_ts=ts,
                              reason=reason, scope="request",
                              rule_id=str(rate))
        return "keep" if keep else "drop"

    def _retention_for(self, st, ts):
        if st.pinned:
            # A pin has a deadline; past it the coupled rule no longer holds,
            # and the request falls back to ordinary sampling.
            if ts > st.pin_deadline_ts:
                return "refuse", "pin_expired"
            if self.budget.mode == "refuse":
                # While disks are refusing, the reserve is the one place a pin
                # may still write. When it is spent, the pin is refused too.
                if self.reserve_used >= self.budget.reserve_bytes:
                    return "refuse", "budget_refuse_reserve_exhausted"
                return "keep_full", "budget_refuse_reserve"
            return "keep_full", "coupled_pin"
        if st.sample_decision == "refuse" or self.budget.mode == "refuse":
            return "refuse", "budget_refuse"
        if st.sample_decision == "drop":
            return "drop_sampled", "sampled_out"
        return "keep_full", "sampled_in"

    def _on_request(self, msg):
        rid = msg.get("request_id")
        ts = float(msg["ts"])
        if not _is_finite(ts):
            self.ledger.write("bad_message", reason="non_finite_ts",
                              request_id=rid, from_ts=None, to_ts=None)
            return
        st = self.requests.get(rid)
        first_sight = st is None
        if first_sight:
            st = RequestState(rid, ts)
            st.sample_decision = self._decide_sample(rid, ts)
            self.requests[rid] = st
        st.hops_seen += 1
        st.first_ts = min(st.first_ts, ts)
        st.last_ts = max(st.last_ts, ts)
        st.service = msg.get("service")
        if msg.get("path") is not None:
            st.paths_seen.append(msg["path"])
        if msg.get("clock_offset_ms") is not None:
            st.clock_offsets.append((msg.get("service"),
                                     float(msg["clock_offset_ms"])))

        stale = self.rules.is_stale(ts)
        if stale:
            # Data stamped before the newest effective ruleset: keep it, but
            # record that older rules governed it. Reading it as if the newer
            # pin covered it would overstate the evidence.
            self.stale_hops += 1
            self.ledger.retention(
                rid, "keep_stale", service=st.service, hop=st.hops_seen,
                from_ts=ts, to_ts=ts, scope="hop",
                reason=f"stale_vs_v{self.rules.version}")

        # A late rule can rescue a request that was sampled out earlier in its
        # flight. Drop the earlier hop loss is already on the books, so the
        # promotion cannot launder it into a clean path -- but the remaining
        # hops are pinned, and replay will still report the earlier gaps.
        if not st.pinned and not st.dropped:
            rule = self._matching_coupled(st, st.last_ts)
            if rule is not None:
                self._pin(st, rule.get("rule_id") or "coupled", "rule_match")

        decision, reason = self._retention_for(st, ts)
        if decision == "refuse":
            self._drop(st, reason, ts)
            return
        if decision == "drop_sampled" and not st.pinned:
            # Record the loss per hop, not just once at first sight: a later
            # pin may promote the request, and every missing hop must remain
            # an explicit gap rather than be silently assumed present.
            self.ledger.retention(rid, "drop_sampled",
                                  service=st.service, hop=st.hops_seen,
                                  from_ts=ts, to_ts=ts, reason=reason,
                                  scope="hop")
            st.sampled_hops.append(st.hops_seen)
            self._maybe_close(st, ts, sampled_hop=True)
            return
        self.ledger.retention(rid, decision, service=st.service,
                              hop=st.hops_seen, from_ts=ts, to_ts=ts,
                              reason=reason, rule_id=st.pin_rule, scope="hop")

        rec = dict(msg)
        rec["_collector_ts"] = ts
        rec["_hop"] = st.hops_seen
        rec["_pinned"] = st.pinned
        rec["_retention"] = decision
        rec["_stale"] = stale
        written = self._ensure_segment().write(rec)
        st.recorded_services.append(msg.get("service"))
        if st.pinned and self.budget.mode == "refuse":
            self.reserve_used += written

        if st.pinned and st.hops_seen % CHECKPOINT_HOP == 0:
            self.ledger.write("checkpoint", request_id=rid,
                              hops_seen=st.hops_seen, last_ts=ts,
                              service=st.service,
                              clock_offsets=st.clock_offsets,
                              from_ts=st.first_ts, to_ts=ts)
        self._maybe_close(st, ts)

    def _maybe_close(self, st, ts, sampled_hop=False):
        expected = self.manifest.get(st.request_id, {}).get("path")
        if expected is None:
            return
        if sampled_hop:
            # A request sampled out is closed when its expected hops are all
            # accounted for (recorded or sampled away); the ledger, not the
            # segment, proves what was lost.
            if st.hops_seen >= len(expected):
                self.close_request(st.request_id, ts, sampled=True)
            return
        if st.recorded_services == expected:
            self.close_request(st.request_id, ts)

    def _drop(self, st, reason, ts):
        if st.drop_reason is not None:
            return
        st.drop_reason = reason
        st.closed = True
        st.dropped = True
        self.ledger.gap(st.request_id, service=st.service, hop=st.hops_seen,
                        reason=reason, from_ts=st.first_ts, to_ts=ts,
                        scope="request")

    def close_request(self, rid, closes_at_ts, sampled=False):
        st = self.requests.get(rid)
        if st is None:
            self.ledger.gap(rid, reason="close_for_unknown_request",
                            from_ts=None, to_ts=closes_at_ts, scope="request")
            return
        st.closed = True
        self.ledger.write("request_close", request_id=rid, hop=st.hops_seen,
                          last_ts=closes_at_ts, service=st.service,
                          pinned=st.pinned, sampled=sampled,
                          from_ts=st.first_ts, to_ts=closes_at_ts)

    def finalize(self):
        self._close_segment()
        for st in self.requests.values():
            if st.closed or st.drop_reason is not None:
                continue
            expected = self.manifest.get(st.request_id, {}).get("path")
            if expected is None:
                self.close_request(st.request_id, st.last_ts,
                                   sampled=bool(st.sampled_hops))
                continue
            if st.recorded_services != expected:
                # The manifest says the path should have reached further than
                # the disk recorded. That includes the case where the tail was
                # sampled away: records cannot prove a hop never written.
                self.ledger.gap(st.request_id, service=st.service,
                                hop=st.hops_seen,
                                reason="path_truncated",
                                from_ts=st.last_ts, to_ts=st.last_ts,
                                scope="request")


def _is_finite(x):
    return x == x and x not in (float("inf"), float("-inf"))


# ---------------------------------------------------------------------------
# Replay / verification
# ---------------------------------------------------------------------------


def iter_segments(out_dir):
    # Only segment files, never the ledger (which may live beside them under
    # any name the caller chose).
    files = sorted(f for f in os.listdir(out_dir)
                   if f.startswith("segment-")
                   and (f.endswith(".jsonl") or f.endswith(".jsonl.gz")))
    for f in files:
        p = os.path.join(out_dir, f)
        opener = gzip.open if p.endswith(".gz") else open
        with opener(p, "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)


def load_ledger(path):
    with open(path, "r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def corrected_ts(rec):
    """Collector timestamp corrected by the hop's own skew estimate."""
    return float(rec["ts"]) - float(rec.get("clock_offset_ms") or 0.0) / 1000.0


def link_between(a, b, tolerance_ms):
    """Classify the join between two recorded hops of one request.

    Prefer hard links (trace_id + parent_span_id). Only when those are absent
    do we fall back to corrected collector time, within tolerance. A skewed
    clock that still leaves a gap after correction is a gap, not evidence.
    """
    if a.get("trace_id") and b.get("trace_id"):
        if a.get("span_id") and b.get("parent_span_id"):
            if a["trace_id"] == b["trace_id"] \
                    and b["parent_span_id"] == a["span_id"]:
                return None, "hard_link"
            return "broken_link:trace_id/parent mismatch", None
    ca, cb = corrected_ts(a), corrected_ts(b)
    dt_ms = abs(cb - ca) * 1000.0
    if dt_ms <= tolerance_ms:
        how = "time_link"
        if not (a.get("span_id") and b.get("parent_span_id")):
            how += "(no_span_ids)"
        return None, f"{how}(corrected_dt={dt_ms:.0f}ms)"
    return (f"clock_gap:corrected_dt={dt_ms:.0f}ms "
            f"tolerance={tolerance_ms}ms"), None


def replay(out_dir, ledger_path, tolerance_ms=DEFAULT_CLOCK_TOLERANCE_MS):
    ledger = load_ledger(ledger_path) \
        if ledger_path and os.path.exists(ledger_path) else []

    hops = {}
    for rec in iter_segments(out_dir):
        rid = rec.get("request_id")
        if rid is None:
            continue
        hops.setdefault(rid, []).append(rec)
    for rid in hops:
        hops[rid].sort(key=lambda r: (int(r.get("_hop", 0)), float(r["ts"])))

    retentions, gaps, manifests = {}, {}, {}
    for e in ledger:
        k = e.get("ledger_kind")
        if k == "retention":
            retentions.setdefault(e["request_id"], []).append(e)
        elif k == "gap":
            gaps.setdefault(e["request_id"], []).append(e)
        elif k == "manifest":
            for m in e.get("requests", []):
                manifests[m["request_id"]] = m

    all_ids = sorted(set(list(hops) + list(retentions) + list(gaps)
                         + list(manifests)))
    summary = {"total_requests": 0, "stitched": 0, "stitched_stale": 0,
               "partial": 0, "missing": 0, "dropped": 0, "sampled_out": 0,
               "evidence_gaps": 0, "stale_hop_count": 0, "stale_requests": 0}
    requests = []
    for rid in all_ids:
        hs = hops.get(rid, [])
        rs = retentions.get(rid, [])
        gs = gaps.get(rid, [])
        manifest = manifests.get(rid)
        entry = {
            "request_id": rid,
            "hops": len(hs),
            "services": [h.get("service") for h in hs],
            "trace_ids": sorted({h["trace_id"] for h in hs
                                 if h.get("trace_id")}) or None,
            "stale": any(bool(h.get("_stale")) for h in hs),
            "stale_hops": sum(1 for h in hs if h.get("_stale")),
            "gaps": [],
            "retentions": [{"decision": r.get("decision"),
                            "reason": r.get("reason"),
                            "from_ts": r.get("from_ts"),
                            "to_ts": r.get("to_ts"),
                            "scope": r.get("scope")}
                           for r in rs],
            "outcome": None,
        }
        summary["stale_hop_count"] += entry["stale_hops"]
        if entry["stale"]:
            summary["stale_requests"] += 1

        dropped = any(r.get("decision") == "refuse" for r in rs) \
            or any(g.get("reason") in ("budget_refuse",
                                        "budget_refuse_reserve_exhausted",
                                        "pin_expired")
                   for g in gs)
        sampled = any(r.get("decision") == "drop_sampled" for r in rs)

        if hs:
            for a, b in zip(hs, hs[1:]):
                reason, how = link_between(a, b, tolerance_ms)
                if reason:
                    entry["gaps"].append({
                        "reason": reason,
                        "between": [a.get("service"), b.get("service")],
                        "from_ts": a["ts"], "to_ts": b["ts"],
                        "link": how})

        # A hop the ledger says was sampled away is a gap even if the
        # surviving neighbours happen to link. Only meaningful when the
        # request has some recorded hops; a wholly sampled-out request is
        # classified as sampled_out below, not as an evidence gap.
        sampled_hop_entries = [r for r in rs
                               if r.get("decision") == "drop_sampled"
                               and r.get("scope") == "hop"]
        if hs:
            for r in sampled_hop_entries:
                entry["gaps"].append({
                    "reason": "sampled_hop_missing",
                    "service": r.get("service"),
                    "from_ts": r.get("from_ts"), "to_ts": r.get("to_ts")})

        # Refused requests: the ledger gap carries the reason and window.
        for g in gs:
            entry["gaps"].append({"reason": g.get("reason"),
                                  "from_ts": g.get("from_ts"),
                                  "to_ts": g.get("to_ts")})

        # Manifest is client-side truth. Even when records link, a missing
        # tail is a gap: records cannot prove a hop that never reached disk.
        # path_truncated already says this from the proxy side; keep only one.
        if manifest and manifest.get("path") and hs:
            if entry["services"] != manifest["path"]:
                entry["expected_path"] = manifest["path"]
                if not any(g.get("reason") == "path_truncated"
                           for g in entry["gaps"]):
                    entry["gaps"].append({
                        "reason": "path_mismatch:recorded={} expected={}".format(
                            entry["services"], manifest["path"])})

        if not hs:
            entry["sampled_hops_missing"] = len(sampled_hop_entries)
            if dropped:
                entry["outcome"] = "missing"
                entry["missing_reason"] = "; ".join(sorted(
                    {g["reason"] for g in gs if g.get("reason")})) \
                    or "budget_refuse"
                summary["missing"] += 1
                summary["dropped"] += 1
            elif sampled_hop_entries:
                # Sampling is a deliberate retention decision, not evidence
                # that is missing: the ledger says exactly which hops were
                # dropped and why. It still is not a success.
                entry["outcome"] = "sampled_out"
                entry["missing_reason"] = "sampled_out"
                summary["sampled_out"] += 1
            else:
                entry["outcome"] = "missing"
                entry["missing_reason"] = "; ".join(sorted(
                    {g["reason"] for g in gs if g.get("reason")})) \
                    or ("no_records(manifest_only)" if manifest else "no_records")
                if not entry["gaps"]:
                    entry["gaps"].append({"reason": entry["missing_reason"]})
                summary["missing"] += 1
        elif entry["gaps"]:
            entry["outcome"] = "partial"
            summary["partial"] += 1
            if dropped:
                summary["dropped"] += 1
            entry["sampled_hops_missing"] = len(sampled_hop_entries)
        elif entry["stale"]:
            entry["outcome"] = "stitched_stale"
            summary["stitched_stale"] += 1
        else:
            entry["outcome"] = "stitched"
            summary["stitched"] += 1
        summary["evidence_gaps"] += len(entry["gaps"])
        requests.append(entry)

    summary["total_requests"] = len(all_ids)

    rules = [{"kind": e.get("ledger_kind"), "version": e.get("version"),
              "effective_ts": e.get("effective_ts"),
              "late_by_ms": e.get("late_by_ms"), "source": e.get("source"),
              "rules": e.get("rules"),
              "superseded_versions": e.get("superseded_versions")}
             for e in ledger
             if e.get("ledger_kind") in ("rule_activation",
                                         "rule_ignored_duplicate")]
    promotions = [{"request_id": e.get("request_id"),
                   "rule_id": e.get("rule_id"), "service": e.get("service"),
                   "reason": e.get("reason"), "hops_seen": e.get("hops_seen"),
                   "from_ts": e.get("from_ts"), "to_ts": e.get("to_ts")}
                  for e in ledger if e.get("ledger_kind") == "pin_promotion"]
    segments = [{"segment": e.get("segment_index"), "mode": e.get("mode"),
                 "level": e.get("level"), "records": e.get("records"),
                 "bytes": e.get("bytes"), "from_ts": e.get("from_ts"),
                 "to_ts": e.get("to_ts")}
                for e in ledger if e.get("ledger_kind") == "segment_close"]
    pressure = [{"free_bytes": e.get("free_bytes"),
                 "capacity_bytes": e.get("capacity_bytes"),
                 "from_mode": e.get("from_mode"), "to_mode": e.get("to_mode"),
                 "from_ts": e.get("from_ts")}
                for e in ledger if e.get("ledger_kind") == "pressure"]
    return {"summary": summary, "requests": requests, "rules": rules,
            "promotions": promotions, "segments": segments, "pressure": pressure}


def render_report(report):
    s = report["summary"]
    lines = [f"requests={s['total_requests']} stitched={s['stitched']} "
             f"stitched_stale={s['stitched_stale']} partial={s['partial']} "
             f"missing={s['missing']} dropped={s['dropped']} "
             f"sampled_out={s['sampled_out']} "
             f"evidence_gaps={s['evidence_gaps']} "
             f"stale_hops={s['stale_hop_count']}"]
    for r in report["requests"]:
        path = " -> ".join(str(x) for x in r["services"]) or "(none)"
        lines.append(f"- {r['request_id']}: {r['outcome']} hops={r['hops']} "
                     f"path={path}")
        if r.get("stale_hops"):
            lines.append(f"    stale_hops={r['stale_hops']} "
                         "(collected under superseded rules)")
        if r.get("missing_reason"):
            lines.append(f"    missing: {r['missing_reason']}")
        for g in r["gaps"]:
            lines.append(f"    gap: {g['reason']}")
    if report["segments"]:
        lines.append("segments:")
        for sg in report["segments"]:
            level = f"(level={sg['level']})" if sg["mode"] == "gz" else ""
            lines.append(f"  #{sg['segment']} {sg['mode']}{level} "
                         f"records={sg['records']} bytes={sg['bytes']} "
                         f"window=[{sg['from_ts']}, {sg['to_ts']}]")
    for e in report["promotions"]:
        lines.append(f"promotion: {e['request_id']} via {e['rule_id']} "
                     f"({e['reason']}) window=[{e['from_ts']}, {e['to_ts']}]")
    for e in report["rules"]:
        if e["kind"] == "rule_activation":
            lines.append(f"rule v{e['version']} src={e['source']} "
                         f"effective={e['effective_ts']} "
                         f"late_by_ms={e['late_by_ms']}")
        else:
            lines.append(f"rule v{e['version']} IGNORED (duplicate) "
                         f"effective={e['effective_ts']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def run_ingest(input_path, out_dir, ledger_path, args):
    budget = Budget(args.capacity_bytes, args.baseline_sample,
                    args.floor_sample, args.reserve_bytes)
    ledger = Ledger(ledger_path)
    proxy = Proxy(out_dir, ledger, budget, args.pin_hold_ms,
                  args.max_segment_records, args.segment_mode)
    ledger.write("run_start", input=input_path, out_dir=out_dir,
                 capacity_bytes=args.capacity_bytes,
                 baseline_sample=args.baseline_sample,
                 floor_sample=args.floor_sample,
                 reserve_bytes=args.reserve_bytes,
                 clock_tolerance_ms=args.clock_tolerance_ms,
                 from_ts=None, to_ts=None)
    arrived = float("-inf")
    with open(input_path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                ledger.write("bad_message", reason="json_parse", line=lineno,
                             error=str(exc), from_ts=None, to_ts=None)
                continue
            stamp = msg.get("arrived_ts", msg.get("ts"))
            if stamp is not None and _is_finite(float(stamp)):
                arrived = max(arrived, float(stamp))
            proxy.handle(msg, arrived if arrived != float("-inf") else 0.0)
    proxy.finalize()
    ledger.write("run_end", from_ts=None, to_ts=None,
                 segments=proxy.segment_index,
                 segment_bytes=proxy.segment_bytes,
                 reserve_used=proxy.reserve_used,
                 dropped=sum(1 for s in proxy.requests.values() if s.dropped),
                 sampled_out=sum(1 for s in proxy.requests.values()
                                 if s.sampled_hops),
                 stale_hops=proxy.stale_hops)
    ledger.close()
    return proxy


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    ing = sub.add_parser("ingest", help="consume a mixed rules/request log")
    ing.add_argument("input")
    ing.add_argument("--out", default="out")
    ing.add_argument("--ledger", default=None)
    ing.add_argument("--capacity-bytes", type=int, default=100_000)
    ing.add_argument("--baseline-sample", type=float, default=0.5)
    ing.add_argument("--floor-sample", type=float, default=0.1)
    ing.add_argument("--reserve-bytes", type=int, default=8_192)
    ing.add_argument("--pin-hold-ms", type=float, default=60_000.0)
    ing.add_argument("--max-segment-records", type=int, default=256)
    ing.add_argument("--segment-mode", choices=["gz", "plain"], default=None)
    ing.add_argument("--clock-tolerance-ms", type=float,
                     default=DEFAULT_CLOCK_TOLERANCE_MS)

    rep = sub.add_parser("replay", help="verify segments against the ledger")
    rep.add_argument("--out", required=True, help="directory with segments")
    rep.add_argument("--ledger", required=True)
    rep.add_argument("--clock-tolerance-ms", type=float,
                     default=DEFAULT_CLOCK_TOLERANCE_MS)
    rep.add_argument("--json", action="store_true")
    rep.add_argument("--fail-on-gap", action="store_true",
                     help="exit 3 if any request is missing or partial")

    args = p.parse_args(argv)
    if args.cmd == "ingest":
        ledger_path = args.ledger or os.path.join(args.out, "ledger.jsonl")
        os.makedirs(args.out, exist_ok=True)
        run_ingest(args.input, args.out, ledger_path, args)
        return 0
    report = replay(args.out, args.ledger, tolerance_ms=args.clock_tolerance_ms)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_report(report))
    if args.fail_on_gap and (report["summary"]["missing"]
                             or report["summary"]["partial"]):
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
