"""Experiment 2: test checksum hypotheses on the 25a7:fa70 feature report 0x06 (7-byte payload)."""
import sys, os, time, ctypes
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probe_24g as P

c = P.cols()
rcv = P.Recv(c["in"])
hf = P.open_h(c["feat"], 0xC0000000)


def getf():
    b = ctypes.create_string_buffer(bytes([6]) + b"\x00" * 7, 8)
    ok = P.hd.HidD_GetFeature(hf, b, 8)
    return " ".join("%02x" % x for x in b.raw) if ok else None


def send(raw8):
    ok = P.hd.HidD_SetFeature(hf, bytes(raw8), 8)
    return bool(ok)


def drain(ms):
    out = []
    t0 = time.time()
    while (time.time() - t0) * 1000 < ms:
        d = rcv.read(20)
        if d:
            out.append(" ".join("%02x" % b for b in d))
    return out


tests = []
for target in (0x55, 0x00, 0xAA, 0xFF, 0x5A, 0xA5):
    for first in (0x81, 0x01, 0x02, 0x03, 0x04):
        p = [0] * 7
        p[0] = first
        p[6] = (target - 0x06 - sum(p)) & 0xFF
        tests.append(("sum=%02x first=%02x" % (target, first), [0x06] + p))

for label, raw in tests:
    ok = send(raw)
    time.sleep(0.03)
    g = getf()
    ins = drain(40)
    print("%-22s SET %s -> GET %s  IN %s" % (label, " ".join("%02x" % x for x in raw[1:]), g, ins), flush=True)
