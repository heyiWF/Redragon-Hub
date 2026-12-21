"""Minimal direct-HID helper for KS104 vendor collections (Col05 cmd / Col06 data)."""
import ctypes, time, hid
from ctypes import wintypes

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_hd = ctypes.WinDLL("hid", use_last_error=True)
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_hd.HidD_SetFeature.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.ULONG]
_hd.HidD_GetFeature.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.ULONG]


class Dev:
    def __init__(self, vid=0x258A, pid=0x0049):
        paths = {}
        for d in hid.enumerate(vid, pid):
            if d.get("usage_page") == 0xFF00:
                p = d["path"].decode() if isinstance(d["path"], bytes) else d["path"]
                paths[p.split("&Col")[1][:2]] = p
        self.h5 = self._open(paths["05"])
        self.h6 = self._open(paths["06"])

    def _open(self, p):
        h = _k32.CreateFileW(p, 0xC0000000, 3, None, 3, 0, None)
        if h in (-1, 0xFFFFFFFFFFFFFFFF):
            raise OSError("open failed %s err=%d" % (p, ctypes.get_last_error()))
        return h

    def close(self):
        _k32.CloseHandle(self.h5); _k32.CloseHandle(self.h6)

    def cmd(self, payload5):
        """Send a 0x05 feature report (report id + 5 bytes)."""
        buf = bytes([0x05] + list(payload5)[:5]).ljust(6, b"\x00")
        return bool(_hd.HidD_SetFeature(self.h5, buf, 6))

    def read05(self):
        b = ctypes.create_string_buffer(b"\x05" + b"\x00" * 5, 6)
        ok = _hd.HidD_GetFeature(self.h5, b, 6)
        return list(b.raw) if ok else None

    def read06(self):
        b = ctypes.create_string_buffer(b"\x06" + b"\x00" * 1031, 1032)
        ok = _hd.HidD_GetFeature(self.h6, b, 1032)
        return bytearray(b.raw) if ok else None

    def write06(self, data):
        """Write a 1032-byte report (report id 0x06 already at data[0])."""
        return bool(_hd.HidD_SetFeature(self.h6, bytes(data[:1032]).ljust(1032, b"\x00"), 1032))

    def query(self):
        self.cmd([0x81, 0, 0, 0, 0]); time.sleep(0.05); return self.read05()

    def read_block(self, blk):
        self.cmd([0x80 | blk, blk, 0, 0, 0]); time.sleep(0.06)
        return self.read06()
