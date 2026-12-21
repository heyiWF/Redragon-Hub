"""Kill testbed driver, relaunch it SUSPENDED on isolated desktop KS104Test, attach Frida + hooks, resume, capture startup HID traffic.

usage: spawn_iso_capture.py OUT.log [duration_sec] [keep_alive(0/1)]
If keep_alive=1 the process is left running (frida detaches when script exits) so later `attach_capture.py` can hook UI-triggered traffic.
"""
import sys, os, time, json, ctypes
from ctypes import wintypes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)
import iso, frida

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateProcessW.restype = wintypes.BOOL
k32.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL,
                               wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
k32.ResumeThread.restype = wintypes.DWORD
k32.ResumeThread.argtypes = [wintypes.HANDLE]
k32.TerminateProcess.restype = wintypes.BOOL
k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]

DESK = "KS104Test"
EXE = iso.EXE
BED = iso.BED
U = ctypes.windll.user32
U.CreateDesktopW.restype = wintypes.HANDLE
U.CreateDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]

class STARTUPINFOW(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
                ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD), ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD), ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD), ("lpReserved2", ctypes.c_void_p),
                ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE)]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE), ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "captures", "capture_24g.log")
    dur = float(sys.argv[2]) if len(sys.argv) > 2 else 8.0
    keep = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    script_path = sys.argv[4] if len(sys.argv) > 4 else os.path.join(TOOLS, "hook_24g.js")
    pid0 = iso.find_testbed_pid()
    if pid0:
        h = k32.OpenProcess(0x0001, False, pid0)
        k32.TerminateProcess(h, 0); k32.CloseHandle(h)
        print("killed old testbed", pid0); time.sleep(0.8)

    hdesk = U.CreateDesktopW(DESK, None, None, 0, 0x10000000, None)
    if not hdesk:
        raise SystemExit("CreateDesktop failed %d" % ctypes.get_last_error())
    si = STARTUPINFOW(); si.cb = ctypes.sizeof(si); si.lpDesktop = "WinSta0\\" + DESK
    pi = PROCESS_INFORMATION()
    cmd = ctypes.create_unicode_buffer('"%s"' % EXE)
    ok = k32.CreateProcessW(EXE, cmd, None, None, False, 0x4 | 0x8, None, BED, ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        raise SystemExit("CreateProcessW failed %d" % ctypes.get_last_error())
    print("spawned suspended pid", pi.dwProcessId)

    lines = []
    lf = open(out, "w", encoding="utf-8")
    session = script = None
    try:
        session = frida.attach(pi.dwProcessId)
        js = open(script_path, "r", encoding="utf-8").read()
        script = session.create_script(js)

        def on_message(m, d):
            if m["type"] == "send":
                p = m["payload"]; s = "[%4d %5dms] %-14s %s" % (p["seq"], p["t"], p["tag"], p["msg"])
            else:
                s = "[frida] " + json.dumps(m)[:300]
            lines.append(s); lf.write(s + "\n"); lf.flush()

        script.on("message", on_message)
        script.load()
        print("hooks loaded; resuming")
    except Exception as e:
        print("attach error:", repr(e))
        k32.TerminateProcess(pi.hProcess, 0)
        raise

    k32.ResumeThread(pi.hThread)
    t0 = time.time()
    while time.time() - t0 < dur:
        time.sleep(0.1)
    print("captured", len(lines), "lines in %.1fs -> %s" % (time.time() - t0, out))
    # status before detaching
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    code = wintypes.DWORD(0xFFFFFFFF)
    k32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
    print("alive_pid=%s exit_code=0x%x" % (iso.find_testbed_pid(), code.value))
    try:
        script.unload(); session.detach()
    except Exception:
        pass
    lf.close()
    if keep:
        time.sleep(0.5)
        print("left testbed running pid", iso.find_testbed_pid())
    else:
        k32.TerminateProcess(pi.hProcess, 0)
        print("terminated testbed")


if __name__ == "__main__":
    main()
