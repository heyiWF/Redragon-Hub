"""KS104 isolated-desktop UI driver.

Runs our own copy of KeyboardDrv.exe (testbed, patched mutex) on a separate
Windows desktop ("KS104Test") so nothing appears on the user's desktop.

usage:
  iso.py launch            start the testbed driver on the isolated desktop (if not running)
  iso.py kill              kill our testbed instance
  iso.py show              show/restore our dialog on the isolated desktop
  iso.py list              list child controls of our dialog (client coords)
  iso.py btn X,Y [...]     BM_CLICK the control under client point
  iso.py raw X,Y [...]     raw WM_LBUTTONDOWN/UP to the control under client point
  iso.py shot OUT.png      PrintWindow screenshot of our dialog
  iso.py pid               print testbed pid and dialog hwnd
"""
import sys, os, time, json, ctypes
from ctypes import wintypes

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BED = os.path.join(ROOT, "testbed")
EXE = os.path.join(BED, "KeyboardDrv.exe")
DESK = "KS104Test"
STATE = os.path.join(BED, "iso_state.json")

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
gdi32 = ctypes.windll.gdi32

ENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

user32.CreateDesktopW.restype = wintypes.HANDLE
user32.CreateDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
user32.OpenDesktopW.restype = wintypes.HANDLE
user32.OpenDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
user32.CloseDesktop.argtypes = [wintypes.HANDLE]
user32.EnumDesktopWindows.argtypes = [wintypes.HANDLE, ENUMPROC, wintypes.LPARAM]
user32.EnumChildWindows.argtypes = [wintypes.HWND, ENUMPROC, wintypes.LPARAM]
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
user32.ClientToScreen.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
user32.GetWindowDC.restype = wintypes.HDC
user32.GetWindowDC.argtypes = [wintypes.HWND]
user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]

gdi32.CreateCompatibleDC.restype = wintypes.HDC
gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
gdi32.SelectObject.restype = wintypes.HGDIOBJ
gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
gdi32.DeleteDC.argtypes = [wintypes.HDC]
gdi32.GetDIBits.argtypes = [wintypes.HDC, wintypes.HBITMAP, wintypes.UINT, wintypes.UINT, ctypes.c_void_p, ctypes.c_void_p, wintypes.UINT]

TH32CS_SNAPPROCESS = 0x2
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260)]

def process_path(pid):
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h: return None
    try:
        buf = ctypes.create_unicode_buffer(1024); size = wintypes.DWORD(1024)
        if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
        return None
    finally:
        kernel32.CloseHandle(h)

def find_testbed_pid():
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    pe = PROCESSENTRY32W(); pe.dwSize = ctypes.sizeof(pe)
    pids = []
    if kernel32.Process32FirstW(snap, ctypes.byref(pe)):
        while True:
            if pe.szExeFile.lower() == "keyboarddrv.exe":
                p = process_path(pe.th32ProcessID)
                if p and os.path.normcase(os.path.abspath(p)) == os.path.normcase(os.path.abspath(EXE)):
                    pids.append(pe.th32ProcessID)
            if not kernel32.Process32NextW(snap, ctypes.byref(pe)): break
    kernel32.CloseHandle(snap)
    return pids[0] if pids else None

def open_desk():
    h = user32.OpenDesktopW(DESK, 0, False, 0x10000000)
    return h or None

def windows_on_desk(hdesk, pid=None):
    out = []
    def cb(h, l):
        p = wintypes.DWORD(); user32.GetWindowThreadProcessId(h, ctypes.byref(p))
        if pid is None or p.value == pid:
            t = ctypes.create_unicode_buffer(256); user32.GetWindowTextW(h, t, 256)
            c = ctypes.create_unicode_buffer(128); user32.GetClassNameW(h, c, 128)
            r = wintypes.RECT(); user32.GetWindowRect(h, ctypes.byref(r))
            out.append(dict(hwnd=h, pid=p.value, cls=c.value, title=t.value, rect=(r.left, r.top, r.right, r.bottom), vis=bool(user32.IsWindowVisible(h))))
        return True
    user32.EnumDesktopWindows(hdesk, ENUMPROC(cb), 0)
    return out

def find_dialog(hdesk, pid):
    for w in windows_on_desk(hdesk, pid):
        if w["title"] == "Redragon KS104":
            return w
    return None

def origin_of(hwnd):
    pt = wintypes.POINT(0, 0); user32.ClientToScreen(hwnd, ctypes.byref(pt))
    return pt.x, pt.y

def children(hwnd):
    kids = []
    def cb(h, l):
        r = wintypes.RECT(); user32.GetWindowRect(h, ctypes.byref(r))
        c = ctypes.create_unicode_buffer(128); user32.GetClassNameW(h, c, 128)
        t = ctypes.create_unicode_buffer(256); user32.GetWindowTextW(h, t, 256)
        kids.append(dict(hwnd=h, cls=c.value, text=t.value, rect=(r.left, r.top, r.right, r.bottom), vis=bool(user32.IsWindowVisible(h))))
        return True
    user32.EnumChildWindows(hwnd, ENUMPROC(cb), 0)
    return kids

def locate(kids, ox, oy, cx, cy):
    tx, ty = ox + cx, oy + cy
    best = None
    for k in kids:
        if not k["vis"]:
            continue
        l, t, r, b = k["rect"]
        if l <= tx < r and t <= ty < b:
            if best is None or (r - l) * (b - t) < (best["rect"][2] - best["rect"][0]) * (best["rect"][3] - best["rect"][1]):
                best = k
    return best, tx, ty

def launch():
    pid = find_testbed_pid()
    if pid:
        print("already running pid", pid); return pid
    hdesk = user32.CreateDesktopW(DESK, None, None, 0, 0x10000000, None) or user32.OpenDesktopW(DESK, 0, False, 0x10000000)
    if not hdesk:
        raise SystemExit("CreateDesktop failed: %d" % ctypes.GetLastError())
    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
                    ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD), ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                    ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD), ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                    ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD), ("lpReserved2", ctypes.c_void_p),
                    ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE)]
    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE), ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]
    si = STARTUPINFOW(); si.cb = ctypes.sizeof(si)
    si.lpDesktop = "WinSta0\\" + DESK
    si.dwFlags = 0x00000001  # STARTF_USESHOWWINDOW
    si.wShowWindow = 1       # SW_SHOWNORMAL
    pi = PROCESS_INFORMATION()
    cmdline = ctypes.create_unicode_buffer('"%s"' % EXE)
    ok = kernel32.CreateProcessW(EXE, cmdline, None, None, False, 0x00000008, None, BED, ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        err = ctypes.GetLastError()
        print("CreateProcess failed", err)
        # retry without window station prefix
        si.lpDesktop = DESK
        ok = kernel32.CreateProcessW(EXE, cmdline, None, None, False, 0x00000008, None, BED, ctypes.byref(si), ctypes.byref(pi))
        if not ok:
            raise SystemExit("CreateProcess failed: %d" % ctypes.GetLastError())
    print("launched pid", pi.dwProcessId)
    for _ in range(40):
        time.sleep(0.25)
        d = find_dialog(hdesk, pi.dwProcessId)
        if d: break
    if d:
        print("dialog:", d)
        user32.ShowWindow(d["hwnd"], 5)
    user32.CloseDesktop(hdesk)
    return pi.dwProcessId

def main():
    if len(sys.argv) < 2:
        print(__doc__); return
    cmd = sys.argv[1]
    if cmd == "launch":
        launch(); return
    if cmd == "pid":
        pid = find_testbed_pid()
        hdesk = open_desk()
        d = find_dialog(hdesk, pid) if (hdesk and pid) else None
        print(json.dumps({"pid": pid, "dialog": d and d["hwnd"], "desk_open": bool(hdesk)}))
        return
    pid = find_testbed_pid()
    if not pid:
        raise SystemExit("testbed driver not running (use iso.py launch)")
    if cmd == "kill":
        kernel32.TerminateProcess(kernel32.OpenProcess(0x0001, False, pid), 0)
        print("killed", pid); return
    hdesk = open_desk()
    if not hdesk:
        raise SystemExit("cannot open desktop")
    d = find_dialog(hdesk, pid)
    if not d:
        # maybe not yet shown: try current windows
        ws = windows_on_desk(hdesk, pid)
        print("no dialog; windows:", [(w["cls"], w["title"], w["rect"]) for w in ws[:6]])
        return
    hwnd = d["hwnd"]
    if cmd == "show":
        user32.ShowWindow(hwnd, 5); print("shown", hwnd, d["rect"])
    elif cmd == "list":
        ox, oy = origin_of(hwnd)
        for k in children(hwnd):
            l, t, r, b = k["rect"]
            print("hwnd=%s class=%-18s text=%r client=(%d,%d)-(%d,%d) vis=%s" % (k["hwnd"], k["cls"], k["text"], l - ox, t - oy, r - ox, b - oy, k["vis"]))
    elif cmd in ("btn", "raw"):
        kids = children(hwnd); ox, oy = origin_of(hwnd)
        for arg in sys.argv[2:]:
            cx, cy = [int(v) for v in arg.split(",")]
            k, tx, ty = locate(kids, ox, oy, cx, cy)
            if not k:
                print("no window at client", cx, cy); continue
            rx, ry = tx - k["rect"][0], ty - k["rect"][1]
            print("%s client(%d,%d) -> hwnd=%s class=%s local(%d,%d)" % (cmd, cx, cy, k["hwnd"], k["cls"], rx, ry))
            if cmd == "btn" and k["cls"] == "Button":
                user32.PostMessageW(k["hwnd"], 0x00F5, 0, 0)
            else:
                lp = (ry << 16) | (rx & 0xFFFF)
                user32.PostMessageW(k["hwnd"], 0x0200, 0, lp)
                user32.PostMessageW(k["hwnd"], 0x0201, 1, lp); time.sleep(0.06)
                user32.PostMessageW(k["hwnd"], 0x0202, 0, lp)
            time.sleep(0.35)
    elif cmd in ("shot", "shotw"):
        if cmd == "shot":
            out = sys.argv[2]; tl, tt, tr, tb = d["rect"]; target = hwnd
        else:
            target = int(sys.argv[2]); out = sys.argv[3]
            rr = wintypes.RECT(); user32.GetWindowRect(target, ctypes.byref(rr)); tl, tt, tr, tb = rr.left, rr.top, rr.right, rr.bottom
        w, h = tr - tl, tb - tt
        class BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                        ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD), ("biSizeImage", wintypes.DWORD),
                        ("biXPelsPerMeter", wintypes.LONG), ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD), ("biClrImportant", wintypes.DWORD)]
        hdc = user32.GetWindowDC(hwnd)
        mdc = gdi32.CreateCompatibleDC(hdc)
        bmp = gdi32.CreateCompatibleBitmap(hdc, w, h)
        gdi32.SelectObject(mdc, bmp)
        ok = user32.PrintWindow(hwnd, mdc, 2)  # PW_RENDERFULLCONTENT
        if not ok:
            user32.PrintWindow(hwnd, mdc, 0)
        class BITMAPINFO(ctypes.Structure):
            _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 3)]
        bi = BITMAPINFO(); bi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -h; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = 0
        buf = ctypes.create_string_buffer(w * h * 4)
        lines = gdi32.GetDIBits(mdc, bmp, 0, h, buf, ctypes.byref(bi), 0)
        gdi32.DeleteObject(bmp); gdi32.DeleteDC(mdc); user32.ReleaseDC(hwnd, hdc)
        if lines == 0:
            print("GetDIBits failed"); return
        from PIL import Image
        img = Image.frombuffer("RGBA", (w, h), buf, "raw", "BGRA", 0, 1).convert("RGB")
        img.save(out)
        print("saved", out, img.size, "printwindow_ok", ok, "rect", d["rect"])
    else:
        print(__doc__)

if __name__ == "__main__":
    main()
