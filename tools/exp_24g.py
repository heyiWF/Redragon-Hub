"""Experiment on 25a7:fa70 receiver vendor channel: send feature 0x06 payloads and read back feature/input."""
import sys, os, time, ctypes
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probe_24g as P
import hid

c = P.cols()
print("cols:", {k: v[-70:] for k, v in c.items()})
rcv = P.Recv(c["in"])
hf = P.open_h(c["feat"], 0xC0000000)


def getf(label=""):
    b = ctypes.create_string_buffer(bytes([6]) + b"\x00" * 7, 8)
    ok = P.hd.HidD_GetFeature(hf, b, 8)
    print("  GET %-14s ok=%s  %s" % (label, bool(ok), " ".join("%02x" % x for x in b.raw)), flush=True)
    return b.raw


def send(payload):
    b = bytes([6] + (list(payload) + [0] * 7)[:7])
    ok = P.hd.HidD_SetFeature(hf, b, 8)
    print("SET %s ok=%s" % (" ".join("%02x" % x for x in b), bool(ok)), flush=True)


def drain(ms):
    t0 = time.time(); got = 0
    while (time.time() - t0) * 1000 < ms:
        d = rcv.read(30)
        if d:
            got += 1
            print("  IN:", " ".join("%02x" % b for b in d), flush=True)
    if not got:
        print("  IN: none (%dms)" % ms, flush=True)


getf("fresh")
drain(200)
for cmd in ([0x81, 0, 0, 0, 0, 0, 0], [0x83, 0xB6, 0, 0, 0, 0, 0], [0x88, 0xB8, 0, 0, 0, 0, 0], [0x84, 0xD4, 0, 0, 0, 0, 0]):
    send(cmd); time.sleep(0.04); getf("after %02x" % cmd[0]); drain(120)
    time.sleep(0.1); getf("  +250ms")
kk = P.k32.CloseHandle(kk) if False else None
