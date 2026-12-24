"""Offline, forward-only packet-prefix validation. No payloads or identifiers are exported."""
import argparse
import collections
import ctypes as ct
import ctypes.util
import struct
import zipfile
from pathlib import Path
from types import SimpleNamespace

from experiments import selector_htb as htb
from .common import PLAN, ROOT, finish, save


class Header(ct.Structure):
    _fields_ = [("sec", ct.c_long), ("us", ct.c_long),
                ("caplen", ct.c_uint32), ("wire", ct.c_uint32)]


def packets(path):
    """libpcap offline reader on Linux, microsecond precision, Ethernet only."""
    lib = ct.CDLL(ctypes.util.find_library("pcap"))
    p = ct.c_void_p
    lib.pcap_open_offline.argtypes = [ct.c_char_p, ct.c_char_p]
    lib.pcap_open_offline.restype = p
    lib.pcap_datalink.argtypes = [p]
    lib.pcap_close.argtypes = [p]
    lib.pcap_next_ex.argtypes = [p, ct.POINTER(ct.POINTER(Header)), ct.POINTER(p)]
    error = ct.create_string_buffer(256)
    obj = lib.pcap_open_offline(bytes(path), error)
    if not obj:
        raise ValueError(error.value)
    try:
        if lib.pcap_datalink(obj) != 1:
            raise ValueError("Ethernet input required")
        header, pkt = ct.POINTER(Header)(), p()
        while True:
            code = lib.pcap_next_ex(obj, ct.byref(header), ct.byref(pkt))
            if code == -2:
                break
            if code != 1:
                raise ValueError("bad packet record")
            rec = header.contents
            yield rec.sec*1_000_000 + rec.us, ct.string_at(pkt, min(rec.caplen, 90))
    finally:
        lib.pcap_close(obj)


def annotations(path):
    out = {}
    with zipfile.ZipFile(path) as z:
        for member in z.namelist():
            if not member.endswith(".csv"):
                continue
            mac = bytes.fromhex(Path(member).stem)
            intervals = []
            for line in z.read(member).decode("utf-8-sig").splitlines():
                lo, hi = map(int, line.split(",")[:2])
                if hi < lo:
                    raise ValueError("inverted annotation")
                intervals.append((lo*1_000_000, hi*1_000_000))
            out[mac] = intervals
    return out


def decode(frame):
    if len(frame) < 38 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4:
        return None
    ihl = (frame[14] & 15)*4
    proto = frame[23]
    size, _, frag = struct.unpack_from("!HHH", frame, 16)
    if (proto not in (6, 17) or frag & 0x3fff or ihl < 20 or
            len(frame) < 18+ihl or size < ihl + (20 if proto == 6 else 8)):
        return None
    return (frame[26:34], frame[14+ihl:18+ihl], proto), size


class Prefix:
    """One decision on the arriving 21st packet. Discard features after scoring."""
    def __init__(self):
        self.last = None
        self.count = 0
        self.times = []
        self.sizes = []
        self.flag = False

    def route(self, t, size, proto, model):
        self.last = t
        self.count += 1
        w = model.window_iats
        if self.count <= w+1:
            self.times.append(t)
            self.sizes.append(size)
        if self.count == w+1:
            flow = SimpleNamespace(flow_id="prefix", protocol="UDP-like" if proto == 17 else "TCP-like",
                                   packet_sizes_bytes=self.sizes,
                                   arrival_offsets_s=[(v-self.times[0])/1e6 for v in self.times],
                                   iats_s=[(b-a)/1e6 for a, b in zip(self.times, self.times[1:])])
            self.flag = model.decide(flow).predicted_attack
            self.times.clear()
            self.sizes.clear()
        return "provisional" if self.count <= w else ("quar" if self.flag else "fast")


def evaluate(path, intervals, model):
    groups = {k: collections.Counter() for k in ("all", "device_window", "outside")}
    active = collections.OrderedDict()
    timeout = PLAN["idle_seconds"]*1_000_000
    seen = skipped = reversals = last = 0
    first = None
    for t, frame in packets(path):
        seen += 1
        result = decode(frame)
        if result is None:
            skipped += 1
            continue
        # Clamp a backwards capture timestamp to the previous eligible time, never reorder.
        if t < last:
            reversals += 1
            t = last
        if first is None:
            first = t
        last = t
        while active and t-next(iter(active.values())).last > timeout:
            active.popitem(last=False)
        key, size = result
        state = active.pop(key, None)
        if state is None:
            state = Prefix()
        active[key] = state
        route = state.route(t, size, key[2], model)
        inside = any(lo <= t <= hi for mac in (frame[:6], frame[6:12])
                     for lo, hi in intervals.get(mac, ()))
        for group in (groups["all"], groups["device_window" if inside else "outside"]):
            group["bytes"] += size
            group["packets"] += 1
            group[route+"_bytes"] += size
            group[route+"_packets"] += 1
            group["starts"] += state.count == 1
            group["mature"] += state.count == model.window_iats+1
            group["flagged"] += state.count == model.window_iats+1 and state.flag
    for g in groups.values():
        for unit in ("packets", "bytes"):
            assert g[unit] == sum(g[k+"_"+unit] for k in ("provisional","fast","quar"))
    a = groups["all"]
    assert seen == skipped + a["packets"] and a["flagged"] <= a["mature"] <= a["starts"]
    assert a["provisional_packets"] <= model.window_iats*a["starts"]
    assert all(a[k] == groups["device_window"][k]+groups["outside"][k] for k in a)
    return dict(capture_packets=seen, excluded=skipped, timestamp_clamps=reversals,
                first_us=first, last_us=last, groups=groups)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    cfg = htb.load_selector_htb_config(ROOT / "configs/selector_htb.json")
    _, models, cal = htb.fit_frozen_selectors(cfg)
    save(args.output/"calibration.json", cal)
    ann = args.inputs / "annotations.zip"
    tags = annotations(ann)
    sources = [ann]
    for day in PLAN["trace_dates"]:
        path = args.inputs/(day+".pcap")
        sources.append(path)
        record = evaluate(path, tags, models["multifeature"])
        save(args.output/(day+".json"), record)
        print(day, record["groups"]["all"], flush=True)
    finish(args.output, sources)


if __name__ == "__main__":
    main()
