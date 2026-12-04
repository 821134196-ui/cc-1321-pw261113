#!/usr/bin/env python3
"""Behavioural tests for the trace proxy and replay verifier."""

import json
import os
import shutil
import tempfile
import unittest

import traceproxy as tp

CAP = 100_000


def run(msgs, **kw):
    """Ingest a list of message dicts and replay; return the report.

    Baseline sampling defaults to 1.0 so tests about stitching, clock skew and
    late rules are not confounded by whole-request sampling. Tests that care
    about sampling pass baseline_sample explicitly.
    """
    out = tempfile.mkdtemp(prefix="tp-")
    try:
        ledger_path = os.path.join(out, "ledger.jsonl")
        ledger = tp.Ledger(ledger_path)
        budget = tp.Budget(CAP, kw.get("baseline_sample", 1.0),
                           kw.get("floor_sample", 0.1),
                           kw.get("reserve_bytes", 8_192))
        proxy = tp.Proxy(out, ledger, budget, kw.get("pin_hold_ms", 60_000),
                         kw.get("max_segment_records", 256),
                         kw.get("segment_mode"))
        arrived = 0.0
        for m in msgs:
            stamp = m.get("arrived_ts", m.get("ts"))
            if stamp is not None:
                arrived = max(arrived, float(stamp))
            proxy.handle(m, arrived)
        proxy.finalize()
        ledger.close()
        return tp.replay(out, ledger_path,
                         tolerance_ms=kw.get("tolerance_ms", 2_000))
    finally:
        shutil.rmtree(out, ignore_errors=True)


def hop(rid, svc, ts, arrived=None, offset=None, linked=True, i=0,
        path="/x"):
    m = {"kind": "request", "request_id": rid, "service": svc, "path": path,
         "ts": ts, "arrived_ts": arrived if arrived is not None else ts}
    if offset is not None:
        m["clock_offset_ms"] = offset
    if linked:
        m["trace_id"] = "tr-" + rid
        m["span_id"] = f"sp-{rid}-{i}"
        m["parent_span_id"] = None if i == 0 else f"sp-{rid}-{i - 1}"
    return m


def manifest(rids_paths):
    return {"kind": "manifest", "arrived_ts": 0.0,
            "requests": [{"request_id": r, "path": p} for r, p in rids_paths]}


def pressure(ts, free):
    return {"kind": "pressure", "ts": ts, "arrived_ts": ts,
            "free_bytes": free, "capacity_bytes": CAP}


def rules(version, eff, arrived, rs):
    return {"kind": "rules", "version": version, "effective_ts": eff,
            "arrived_ts": arrived, "rules": rs}


def by_id(report):
    return {r["request_id"]: r for r in report["requests"]}


class TestStitching(unittest.TestCase):
    def test_clean_chain_stitches_by_hard_link(self):
        msgs = [manifest([("a", ["gw", "auth", "db"])]),
                hop("a", "gw", 10.0, i=0), hop("a", "auth", 11.0, i=1),
                hop("a", "db", 12.0, i=2)]
        rep = run(msgs)
        e = by_id(rep)["a"]
        self.assertEqual(e["outcome"], "stitched")
        self.assertEqual(e["services"], ["gw", "auth", "db"])
        self.assertEqual(e["gaps"], [])

    def test_skewed_clock_links_after_correction(self):
        # Collector clock is +4.5s ahead on the second hop; correcting by the
        # recorded offset closes the join. Both hops are unlinked, so the
        # verifier has only the corrected timestamp to go on.
        msgs = [manifest([("a", ["gw", "auth"])]),
                hop("a", "gw", 10.0, offset=0.0, i=0, linked=False),
                hop("a", "auth", 15.0, offset=4500.0, i=1, linked=False)]
        # Stored ts is 15.0; corrected = 15.0 - 4.5 = 10.5, within 2s.
        rep = run(msgs)
        e = by_id(rep)["a"]
        self.assertNotIn("clock_gap", " ".join(g["reason"] for g in e["gaps"]))

    def test_unexplained_clock_gap_is_a_gap(self):
        msgs = [manifest([("a", ["gw", "auth"])]),
                hop("a", "gw", 10.0, i=0, linked=False),
                hop("a", "auth", 40.0, i=1, linked=False)]
        rep = run(msgs)
        e = by_id(rep)["a"]
        self.assertEqual(e["outcome"], "partial")
        self.assertTrue(any("clock_gap" in g["reason"] for g in e["gaps"]))

    def test_broken_hard_link_is_a_gap(self):
        a = hop("a", "gw", 10.0, i=0)
        b = hop("a", "auth", 11.0, i=1)
        b["parent_span_id"] = "sp-someone-else"
        rep = run([manifest([("a", ["gw", "auth"])]), a, b])
        e = by_id(rep)["a"]
        self.assertEqual(e["outcome"], "partial")
        self.assertTrue(any("broken_link" in g["reason"] for g in e["gaps"]))


class TestMissingIsNotSuccess(unittest.TestCase):
    def test_refused_request_is_missing_not_stitched(self):
        msgs = [manifest([("a", ["gw"])]), pressure(5.0, 1_000),
                hop("a", "gw", 6.0)]
        rep = run(msgs)
        e = by_id(rep)["a"]
        self.assertEqual(e["outcome"], "missing")
        self.assertEqual(e["hops"], 0)
        self.assertIn("budget_refuse", e["missing_reason"])
        self.assertEqual(rep["summary"]["dropped"], 1)

    def test_manifest_only_request_is_missing(self):
        rep = run([manifest([("ghost", ["gw", "db"])])])
        e = by_id(rep)["ghost"]
        self.assertEqual(e["outcome"], "missing")
        self.assertIn("no_records", e["missing_reason"])

    def test_truncated_path_is_partial_even_if_records_link(self):
        msgs = [manifest([("a", ["gw", "auth", "db"])]),
                hop("a", "gw", 10.0, i=0), hop("a", "auth", 11.0, i=1)]
        rep = run(msgs)
        e = by_id(rep)["a"]
        self.assertEqual(e["outcome"], "partial")
        self.assertNotEqual(e["services"], ["gw", "auth", "db"])

    def test_drop_without_ledger_gap_is_not_success(self):
        # Sampled-out request with records would be a contradiction; force it.
        msgs = [manifest([("a", ["gw", "auth"])]),
                hop("a", "gw", 10.0, i=0)]
        rep = run(msgs, baseline_sample=0.0)
        # a is sampled out at first sight: no records and no ledger gap either,
        # just a sampled decision. Either way it must not be "stitched".
        e = by_id(rep)["a"]
        self.assertNotEqual(e["outcome"], "stitched")


class TestLateRulesAndStale(unittest.TestCase):
    def test_duplicate_ruleset_is_ignored(self):
        r = [{"rule_id": "x", "service": None, "path": None,
              "action": "coupled", "retention": "full",
              "valid_from_ts": 0.0, "valid_until_ts": 999.0}]
        rep = run([rules(1, 0.0, 0.0, r), rules(1, 0.0, 5.0, r)])
        self.assertEqual(rep["summary"]["total_requests"], 0)
        self.assertTrue(any(x["kind"] == "rule_ignored_duplicate"
                            for x in rep["rules"]))

    def test_late_rule_promotes_in_flight_request(self):
        r = [{"rule_id": "inc", "service": None, "path": "/pay",
              "action": "coupled", "retention": "full",
              "valid_from_ts": 20.0, "valid_until_ts": 60.0}]
        msgs = [manifest([("a", ["gw", "auth", "pay"])]),
                hop("a", "gw", 19.0, i=0, path="/pay"),
                hop("a", "auth", 20.0, i=1, path="/pay"),
                # Rule takes effect at 20 but is only delivered at 30.
                rules(1, 20.0, 30.0, r),
                hop("a", "pay", 31.0, i=2, path="/pay")]
        rep = run(msgs, baseline_sample=0.0)
        e = by_id(rep)["a"]
        # Sampled out at first sight -> earlier hops are gone; still, the
        # promotion must be recorded and the final hop pinned.
        self.assertTrue(any(p["request_id"] == "a" for p in rep["promotions"]))
        self.assertNotEqual(e["outcome"], "stitched")

    def test_late_rule_late_by_ms_recorded(self):
        r = [{"rule_id": "inc", "service": None, "path": None,
              "action": "coupled", "retention": "full",
              "valid_from_ts": 20.0, "valid_until_ts": 60.0}]
        rep = run([rules(1, 20.0, 25.0, r)])
        act = [x for x in rep["rules"] if x["kind"] == "rule_activation"][0]
        self.assertEqual(act["late_by_ms"], 5000.0)

    def test_stale_data_is_flagged_not_promoted(self):
        r0 = [{"rule_id": "old", "service": None, "path": None,
               "action": "sampled", "retention": "sampled",
               "valid_from_ts": 0.0, "valid_until_ts": 999.0}]
        r1 = [{"rule_id": "new", "service": None, "path": None,
               "action": "coupled", "retention": "full",
               "valid_from_ts": 15.0, "valid_until_ts": 999.0}]
        msgs = [manifest([("a", ["gw", "auth"])]),
                rules(1, 0.0, 0.0, r0),
                hop("a", "gw", 5.0, arrived=5.0, i=0),
                rules(2, 15.0, 16.0, r1),
                # A lagging collector delivers a hop stamped 6.0 after v2 is
                # effective: it is stale, and must remain stale.
                hop("a", "auth", 6.0, arrived=17.0, i=1)]
        rep = run(msgs)
        e = by_id(rep)["a"]
        self.assertGreater(e["stale_hops"], 0)
        self.assertEqual(e["outcome"], "stitched_stale")


class TestBudgetBranches(unittest.TestCase):
    def _one(self, free):
        return run([manifest([("a", ["gw", "db"])]),
                    pressure(5.0, free),
                    hop("a", "gw", 6.0, i=0),
                    hop("a", "db", 7.0, i=1)], baseline_sample=1.0)

    def test_tight_compresses_segment(self):
        rep = self._one(20_000)
        self.assertTrue(all(s["mode"] == "gz" for s in rep["segments"]))
        self.assertEqual(by_id(rep)["a"]["outcome"], "stitched")

    def test_critical_floor_sampling_still_keeps_pinned(self):
        r = [{"rule_id": "pin", "service": None, "path": None,
              "action": "coupled", "retention": "full",
              "valid_from_ts": 0.0, "valid_until_ts": 999.0}]
        msgs = [manifest([("a", ["gw", "db"])]), rules(1, 0.0, 0.0, r),
                pressure(5.0, 6_000), hop("a", "gw", 6.0, i=0),
                hop("a", "db", 7.0, i=1)]
        rep = run(msgs)
        e = by_id(rep)["a"]
        self.assertEqual(e["outcome"], "stitched")

    def test_refuse_but_pin_uses_reserve(self):
        # Pin only request "a"; "z" has no rule and must be refused outright.
        r = [{"rule_id": "pin", "service": None, "path": None,
              "request_id": "a",
              "action": "coupled", "retention": "full",
              "valid_from_ts": 0.0, "valid_until_ts": 999.0}]
        msgs = [manifest([("a", ["gw", "db"]), ("z", ["gw"])]),
                rules(1, 0.0, 0.0, r),
                pressure(5.0, 1_000),
                hop("a", "gw", 6.0, i=0), hop("a", "db", 7.0, i=1),
                hop("z", "gw", 8.0)]
        rep = run(msgs)
        self.assertEqual(by_id(rep)["a"]["outcome"], "stitched")
        self.assertEqual(by_id(rep)["z"]["outcome"], "missing")

    def test_reserve_exhausted_refuses_pin(self):
        r = [{"rule_id": "pin", "service": None, "path": None,
              "action": "coupled", "retention": "full",
              "valid_from_ts": 0.0, "valid_until_ts": 999.0}]
        msgs = [manifest([("a", ["gw"])]), rules(1, 0.0, 0.0, r),
                pressure(5.0, 1_000), hop("a", "gw", 6.0)]
        rep = run(msgs, reserve_bytes=0)
        e = by_id(rep)["a"]
        self.assertEqual(e["outcome"], "missing")
        self.assertIn("reserve_exhausted", e["missing_reason"])

    def test_pin_expiry_refuses_hop(self):
        r = [{"rule_id": "pin", "service": None, "path": None,
              "action": "coupled", "retention": "full",
              "valid_from_ts": 0.0, "valid_until_ts": 999.0}]
        msgs = [manifest([("a", ["gw", "db"])]), rules(1, 0.0, 0.0, r),
                hop("a", "gw", 6.0, i=0),
                hop("a", "db", 200.0, i=1)]
        rep = run(msgs, pin_hold_ms=1_000)
        e = by_id(rep)["a"]
        self.assertEqual(e["outcome"], "partial")
        self.assertTrue(any("pin_expired" in g["reason"] for g in e["gaps"]))


class TestRetentionLedger(unittest.TestCase):
    def test_every_decision_has_a_window(self):
        msgs = [manifest([("a", ["gw"])]),
                pressure(5.0, 20_000), hop("a", "gw", 6.0)]
        rep = run(msgs)
        # tight -> gz; the hop is kept and every segment records its window
        # and byte count, so a reader can distinguish compression from loss.
        self.assertTrue(all(s["mode"] == "gz" for s in rep["segments"]))
        for sg in rep["segments"]:
            self.assertIsNotNone(sg["from_ts"])
            self.assertIsNotNone(sg["to_ts"])
            self.assertGreater(sg["bytes"], 0)

    def test_whole_request_sampling_is_reproducible(self):
        b = tp.Budget(CAP)
        first = b.sample_keep("req-xyz", 0.35)
        self.assertEqual(first, b.sample_keep("req-xyz", 0.35))
        self.assertFalse(b.sample_keep("any", 0.0))
        self.assertTrue(b.sample_keep("any", 1.0))


class TestSample(unittest.TestCase):
    def test_sample_scenario_has_the_expected_shape(self):
        here = os.path.dirname(os.path.abspath(__file__))
        sample = os.path.join(here, "..", "sample", "incident.jsonl")
        out = tempfile.mkdtemp(prefix="tp-sample-")
        try:
            ledger = os.path.join(out, "ledger.jsonl")
            tp.run_ingest(sample, out, ledger, Args(out))
            rep = tp.replay(out, ledger, 2_000)
        finally:
            shutil.rmtree(out, ignore_errors=True)
        s = by_id(rep)
        self.assertEqual(s["req-victor"]["outcome"], "stitched")
        self.assertEqual(s["req-juliet"]["outcome"], "stitched")
        self.assertEqual(s["req-papa"]["outcome"], "stitched")
        self.assertEqual(s["req-uniform"]["outcome"], "missing")
        self.assertEqual(s["req-november"]["outcome"], "partial")
        self.assertTrue(any(p["request_id"] == "req-juliet"
                            for p in rep["promotions"]))
        self.assertTrue(any(p["request_id"] == "req-november"
                            for p in rep["promotions"]))
        self.assertGreater(rep["summary"]["stale_hop_count"], 0)
        self.assertEqual(rep["summary"]["dropped"], 1)
        # Every segment state shows up: plain, tight(gz9), critical/refuse(gz).


class Args:
    capacity_bytes = CAP
    baseline_sample = 0.5
    floor_sample = 0.1
    reserve_bytes = 4_096
    clock_tolerance_ms = 2_000
    pin_hold_ms = 60_000
    max_segment_records = 256
    segment_mode = None

    def __init__(self, out=None):
        self.out = out


if __name__ == "__main__":
    unittest.main(verbosity=2)
