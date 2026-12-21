"""Probe the 25a7:fa70 2.4G receiver vendor collections.

  Col02: usage page FF01, input report id 0x02, 7 payload bytes (device -> host)
  Col06: usage page FF02, feature report id 0x06, 7 payload bytes (host -> device)

ops:
  listen [ms]            passively read input reports
  q                      send feature [81 00 00 00 00 00 00] then listen
  readb6|readb8|readd4   send wired-style cmd (83 b6.., 88 b8.., 84 d4..) then listen
  send:HEX [listen_ms]   send feature payload (hex bytes, padded to 7) then listen
  getf                   HidD_GetFeature(0x06) and print
"""
import sys, time, ctypes, hid
from ctypes import wintypes

VID, PID = 0x25A7, 0xFA70
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
hd = ctypes.WinDLL("hid", use_last_error=True)

k32.CreateFileW.restype = wintypes.HANDLE
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.CreateEventW.restype = wintypes.HANDLE
k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
k32.WaitForSingleObject.restype = wintypes.DWORD
k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
hd.HidD_SetFeature.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.ULONG]
hd.HidD_GetFeature.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.ULONG]
k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
k32.GetOverlappedResult.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]

class OVERLAPPED(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p),
                ("Offset", wintypes.DWORD), ("OffsetHigh", wintypes.DWORD), ("hEvent", wintypes.HANDLE)]


def cols():
    out = {}
    for d in hid.enumerate(VID, PID):
        p = d["path"]
        s = p.decode(errors="replace") if isinstance(p, bytes) else p
        if d["usage_page"] == 0xFF01 and d["usage"] == 0x00:
            out["in"] = s
        elif d["usage_page"] == 0xFF02 and d["usage"] == 0x02:
            out["feat"] = s
    return out


def open_h(path, access, flags=0):
    h = k32.CreateFileW(path, access, 3, None, 3, flags, None)
    if h in (-1, 0xFFFFFFFFFFFFFFFF):
        raise OSError("open failed err=%d path=%s" % (ctypes.get_last_error(), path[-60:]))
    return h


class Recv:
    def __init__(self, path):
        self.h = open_h(path, 0x80000000, 0x40000000)  # GENERIC_READ | FILE_FLAG_OVERLAPPED
        self.ev = k32.CreateEventW(None, True, False, None)

    def read(self, timeout_ms):
        buf = ctypes.create_string_buffer(64)
        ov = OVERLAPPED(); ov.hEvent = self.ev
        n = wintypes.DWORD(0)
        k32.ResetEvent(self.ev)
        ok = k32.ReadFile(self.h, buf, 64, ctypes.byref(n), ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err == 997:  # ERROR_IO_PENDING
                r = k32.WaitForSingleObject(self.ev, timeout_ms)
                if r != 0:
                    k32.CancelIoEx(self.h, ctypes.byref(ov))
                    return None
                if not k32.GetOverlappedResult(self.h, ctypes.byref(ov), ctypes.byref(n), True):
                    return None
            elif err == 234:  # ERROR_MORE_DATA
                pass
            else:
                return None
        data = buf.raw[:n.value]
        return data


def main():
    c = cols()
    if "in" not in c or "feat" not in c:
        raise SystemExit("receiver vendor collections not found: %r" % list(c))
    rcv = Recv(c["in"])
    hf = open_h(c["feat"], 0xC0000000)  # GENERIC_READ | GENERIC_WRITE

    def show(label, data):
        print("%s: %s" % (label, " ".join("%02x" % b for b in data) if data else None), flush=True)

    def listen(ms):
        t0 = time.time(); got = 0
        while (time.time() - t0) * 1000 < ms:
            d = rcv.read(40)
            if d:
                got += 1
                show("  IN", d)
        if not got:
            print("  IN: (nothing in %d ms)" % ms)

    def send(payload):
        b = bytes([0x06] + (list(payload) + [0] * 7)[:7])
        ok = hd.HidD_SetFeature(hf, b, 8)
        print("SET %s -> %s err=%d" % (" ".join("%02x" % x for x in b), bool(ok), ctypes.get_last_error() if not ok else 0))

    def getf():
        b = ctypes.create_string_buffer(bytes([0x06]) + b"\x00" * 7, 8)
        ok = hd.HidD_GetFeature(hf, b, 8)
        print("GET 0x06 -> %s %s" % (bool(ok), " ".join("%02x" % x for x in b.raw)))

    ops = sys.argv[1:] or ["listen"]
    for op in ops:
        if op == "listen":
            print("-- passive listen 400ms"); listen(400)
        elif op == "q":
            print("-- query"); send([0x81, 0, 0, 0, 0]); listen(300)
        elif op in ("readb6", "readb8", "readd4"):
            blk = {"readb6": (0x83, 0xB6), "readb8": (0x88, 0xB8), "readd4": (0x84, 0xD4)}[op]
            print("--", op); send([blk[0], blk[1], 0, 0, 0]); listen(400)
        elif op == "getf":
            getf()
        elif op.startswith("send:"):
            parts = op[5:].split(",")
            data = bytes(int(x, 16) for x in parts[0].split())
            ms = int(parts[1]) if len(parts) > 1 else 400
            print("-- send", " ".join("%02x" % x for x in data)); send(data); listen(ms)
        elif op == "getlisten":
            getf(); listen(200)
        elif op.startswith("wait:"):
            time.sleep(int(op[5:]) / 1000.0)
    k32.CloseHandle(hf); k32.CloseHandle(rcv.h)


if __name__ == "__main__":
    main()
