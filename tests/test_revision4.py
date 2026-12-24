"""Regression checks for the new estimands. No network or protected input required."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from revision4 import controls as c
from revision4.historical import read, smooth, sign, holm
from revision4.packets import Prefix, decode


class RevisionTests(unittest.TestCase):
    def test_one_decision_and_no_future(self):
        calls = []
        def decide(flow):
            calls.append((len(flow.packet_sizes_bytes), len(flow.iats_s)))
            return SimpleNamespace(predicted_attack=True)
        model = SimpleNamespace(window_iats=20,decide=decide)
        prefix = Prefix()
        route = [prefix.route(j, 600, 17, model) for j in range(55)]
        self.assertEqual(calls,[(21,20)])
        self.assertEqual(route,["provisional"]*20+["quar"]*35)

    def test_decode(self):
        packet = bytearray(42)
        packet[12:15] = b"\x08\x00\x45"
        packet[17],packet[23] = 28,17
        self.assertEqual(decode(packet)[1],28)
        packet[20] = 32
        self.assertIsNone(decode(packet))
        self.assertIsNone(decode(b""))

    def test_buffer_includes_service(self):
        queue = c.FIFO(100,100)
        self.assertEqual([queue.offer(c.Packet(t,100,False,False,False))
                          for t in [0,.999,1]],[1,None,2])

    def test_drr_path_and_pacing(self):
        events = [c.Packet(t,100,True,True,False) for t in [0,.01,.02]]
        for cap, expected in [(None,[1,2,3]),(50,[1,3,5])]:
            self.assertEqual([t for _,t in c.drr(events,[500,500],100,[25,25],cap)],expected)
        mixed = events + [c.Packet(1.1,100,False,False,False)]
        self.assertEqual([t for _,t in c.drr(mixed,[500,500],100,[100,100],50)],
                         [1,2.1,3.1,5.1])

    def test_statistics_and_limits(self):
        self.assertEqual(sign([0,1,1,1]),.25)
        self.assertEqual(sign([0,0]),1)
        self.assertAlmostEqual(holm({"a":.01,"b":.015})["b"],.02)
        for f,q,gain in [(0,8,5.6),(8,0,2.4),(7,3,0),(1,1,0),(7,1,1.4)]:
            self.assertAlmostEqual(smooth(f,q),gain)

    def test_malformed_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp)/"test.json"
            for invalid in ['{"k":1,"k":2}','{"v":NaN}']:
                f.write_text(invalid)
                with self.assertRaises(ValueError):
                    read(f)
