"""Dump items of all SysTreeView32 controls in a driver window (isolated desktop).

The target is a 32-bit process; tree messages are not marshaled cross-process,
so the TVITEMW struct + text buffer are allocated inside the target process.
"""
import sys, ctypes
from ctypes import wintypes
sys.path.insert(0, r"C:\Users\hector.liu\redragon-ks104\tools")
import iso
u = iso.user32
k = iso.kernel32
u.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
u.SendMessageW.restype = ctypes.c_ssize_t
k.OpenProcess.restype = wintypes.HANDLE
k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.VirtualAllocEx.restype = ctypes.c_void_p
k.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
k.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

class TVITEMW32(ctypes.Structure):
    _fields_ = [("mask", ctypes.c_uint), ("hItem", ctypes.c_uint), ("state", ctypes.c_uint), ("stateMask", ctypes.c_uint),
                ("pszText", ctypes.c_uint), ("cchTextMax", ctypes.c_int), ("iImage", ctypes.c_int), ("iSelectedImage", ctypes.c_int),
                ("cChildren", ctypes.c_int), ("lParam", ctypes.c_uint)]

TVGN_ROOT, TVGN_NEXT, TVGN_CHILD, TVGN_CARET = 0, 1, 4, 9
TVIF_TEXT = 1
TVM_GETNEXTITEM, TVM_GETITEMW = 0x110A, 0x113E

def main():
    pid = iso.find_testbed_pid(); h = iso.open_desk()
    title = sys.argv[1] if len(sys.argv) > 1 else "OemDrvMacroTopWindow"
    hp = k.OpenProcess(0x0008 | 0x0010 | 0x0020 | 0x0400, False, pid)  # VM_OPERATION|VM_READ|VM_WRITE|QUERY_INFORMATION
    base = k.VirtualAllocEx(hp, None, 4096, 0x3000, 0x04)  # COMMIT|RESERVE, PAGE_READWRITE
    if not base: raise SystemExit("VirtualAllocEx failed")
    def item_text(hwnd, hitem):
        buf_va = base + 256
        it = TVITEMW32(); it.mask = TVIF_TEXT; it.hItem = hitem & 0xffffffff
        it.pszText = buf_va & 0xffffffff; it.cchTextMax = 512
        n = ctypes.c_size_t(0)
        k.WriteProcessMemory(hp, base, ctypes.byref(it), ctypes.sizeof(it), ctypes.byref(n))
        u.SendMessageW(hwnd, TVM_GETITEMW, 0, base)
        raw = ctypes.create_string_buffer(1024)
        k.ReadProcessMemory(hp, buf_va, raw, 1024, ctypes.byref(n))
        return raw.raw.decode("utf-16-le", "replace").split("\x00")[0]
    def walk(hwnd, hitem, depth, out):
        while hitem:
            out.append("  " * depth + "- " + repr(item_text(hwnd, hitem)))
            ch = u.SendMessageW(hwnd, TVM_GETNEXTITEM, TVGN_CHILD, hitem)
            if ch: walk(hwnd, ch, depth + 1, out)
            hitem = u.SendMessageW(hwnd, TVM_GETNEXTITEM, TVGN_NEXT, hitem)
    for w in iso.windows_on_desk(h, pid):
        if w["title"] == title:
            ox, oy = iso.origin_of(w["hwnd"])
            for c in iso.children(w["hwnd"]):
                if c["cls"] == "SysTreeView32":
                    l, t, r, b = c["rect"]
                    out = []
                    root = u.SendMessageW(c["hwnd"], TVM_GETNEXTITEM, TVGN_ROOT, 0)
                    walk(c["hwnd"], root, 0, out)
                    caret = u.SendMessageW(c["hwnd"], TVM_GETNEXTITEM, TVGN_CARET, 0)
                    print("tree hwnd=%s client=(%d,%d)-(%d,%d) caret=%s" % (c["hwnd"], l-ox, t-oy, r-ox, b-oy, caret))
                    for l_ in out: print("   ", l_)
                    if not out: print("    (empty)")
    k.VirtualFreeEx(hp, base, 0, 0x8000)
    k.CloseHandle(hp)

if __name__ == "__main__":
    main()
