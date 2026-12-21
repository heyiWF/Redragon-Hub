"""List HID collections of interest (Redragon wired 258a:0049 and receivers) via hid.enumerate + HidP_GetCaps."""
import sys, ctypes, hid
from ctypes import wintypes

HID = ctypes.WinDLL("hid", use_last_error=True)
K32 = ctypes.WinDLL("kernel32", use_last_error=True)


class HIDP_CAPS(ctypes.Structure):
    _fields_ = [("Usage", wintypes.USHORT), ("UsagePage", wintypes.USHORT), ("InputReportByteLength", wintypes.USHORT),
                ("OutputReportByteLength", wintypes.USHORT), ("FeatureReportByteLength", wintypes.USHORT),
                ("Reserved", wintypes.USHORT * 17), ("NumberLinkCollectionNodes", wintypes.USHORT), ("NumberInputButtonCaps", wintypes.USHORT),
                ("NumberInputValueCaps", wintypes.USHORT), ("NumberInputDataIndices", wintypes.USHORT), ("NumberOutputButtonCaps", wintypes.USHORT),
                ("NumberOutputValueCaps", wintypes.USHORT), ("NumberOutputDataIndices", wintypes.USHORT), ("NumberFeatureButtonCaps", wintypes.USHORT),
                ("NumberFeatureValueCaps", wintypes.USHORT), ("NumberFeatureDataIndices", wintypes.USHORT)]

K32.CreateFileW.restype = wintypes.HANDLE
K32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
K32.CloseHandle.argtypes = [wintypes.HANDLE]
HID.HidD_GetPreparsedData.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
HID.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
HID.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(HIDP_CAPS)]


def caps(path):
    h = K32.CreateFileW(path, 0, 3, None, 3, 0, None)
    if h in (-1, 0xFFFFFFFFFFFFFFFF):
        return None
    try:
        pp = ctypes.c_void_p()
        c = HIDP_CAPS()
        if HID.HidD_GetPreparsedData(h, ctypes.byref(pp)):
            ok = HID.HidP_GetCaps(pp, ctypes.byref(c))
            HID.HidD_FreePreparsedData(pp)
            return c if ok else None
        return None
    finally:
        K32.CloseHandle(h)


def main():
    flt = None
    if len(sys.argv) > 1:
        flt = {int(x, 16) for x in sys.argv[1].split(",")}
    seen = set()
    for d in hid.enumerate():
        if flt and d["vendor_id"] not in flt and d["product_id"] not in flt:
            continue
        path = d["path"].decode(errors="replace") if isinstance(d["path"], bytes) else d["path"]
        if path in seen:
            continue
        seen.add(path)
        c = caps(path)
        tail = path.split("\\")[-1] if "\\" in path else path
        if c:
            print("%04x:%04x up=%04x u=%04x in=%3d out=%3d feat=%3d if=%s  %-26s %s" % (
                d["vendor_id"], d["product_id"], c.UsagePage, c.Usage, c.InputReportByteLength, c.OutputReportByteLength,
                c.FeatureReportByteLength, d.get("interface_number"), (d.get("product_string") or "")[:26], tail[-120:]))
        else:
            print("%04x:%04x (caps n/a) if=%s %s" % (d["vendor_id"], d["product_id"], d.get("interface_number"), tail[-120:]))


if __name__ == "__main__":
    main()
