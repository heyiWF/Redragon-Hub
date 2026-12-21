"""Attach Frida HID hooks to the testbed driver (isolated desktop) and drive its UI.

usage: capture2.py <outfile> <actions> [tail_seconds]
actions: "wait:MS", "btn:X,Y" (client coords; BM_CLICK on Button controls), "raw:X,Y", "mark:NAME"
"""
import sys, os, time, json, ctypes
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import frida
import iso

out = sys.argv[1]
spec = sys.argv[2] if len(sys.argv) > 2 else ""
tail = float(sys.argv[3]) if len(sys.argv) > 3 else 1.5

pid = iso.find_testbed_pid()
if not pid:
    raise SystemExit("testbed driver not running")
hdesk = iso.open_desk()
d = iso.find_dialog(hdesk, pid)
hwnd = d["hwnd"]

def send_click(cx, cy, raw=False):
    kids = iso.children(hwnd); ox, oy = iso.origin_of(hwnd)
    k, tx, ty = iso.locate(kids, ox, oy, cx, cy)
    if not k:
        return "no control at %d,%d" % (cx, cy)
    rx, ry = tx - k["rect"][0], ty - k["rect"][1]
    if not raw and k["cls"] == "Button":
        iso.user32.PostMessageW(k["hwnd"], 0x00F5, 0, 0)
    else:
        lp = (ry << 16) | (rx & 0xFFFF)
        iso.user32.PostMessageW(k["hwnd"], 0x0200, 0, lp)
        iso.user32.PostMessageW(k["hwnd"], 0x0201, 1, lp); time.sleep(0.06)
        iso.user32.PostMessageW(k["hwnd"], 0x0202, 0, lp)
    return "hwnd=%s class=%s local(%d,%d)" % (k["hwnd"], k["cls"], rx, ry)

session = frida.attach(pid)
script = session.create_script(open(os.path.join(HERE, "hook_hid.js"), encoding="utf-8").read())
lines = []
def on_message(message, data):
    if message["type"] == "send":
        p = message["payload"]
        lines.append("[%6d ms][%s] %s" % (p.get("t", 0), p["tag"], p["msg"]))
    else:
        lines.append("[frida] %s" % json.dumps(message, ensure_ascii=False))
script.on("message", on_message)
script.load()
time.sleep(0.4)

for item in [s.strip() for s in spec.split(";") if s.strip()]:
    cmd, _, arg = item.partition(":")
    if cmd == "wait":
        time.sleep(int(arg) / 1000.0)
    elif cmd in ("btn", "raw"):
        cx, cy = [int(v) for v in arg.split(",")]
        info = send_click(cx, cy, raw=(cmd == "raw"))
        lines.append(">>> %s %s -> %s" % (cmd, arg, info))
    elif cmd == "mark":
        lines.append(">>> mark %s" % arg)
    elif cmd == "popup":
        # click item IDX in the visible top-level empty-title #32770 popup
        idx = int(arg)
        pops = [w for w in iso.windows_on_desk(hdesk, pid) if w["vis"] and w["cls"] == "#32770" and w["title"] == ""]
        if not pops:
            lines.append(">>> popup %d -> no popup" % idx)
        else:
            pop = pops[0]; pw = pop["rect"][2] - pop["rect"][0]; ph = pop["rect"][3] - pop["rect"][1]
            n = 22; ih = ph / n
            px = pw // 2; py = int(ih * idx + ih / 2)
            lp = ((py & 0xFFFF) << 16) | (px & 0xFFFF)
            iso.user32.PostMessageW(pop["hwnd"], 0x0200, 0, lp)
            iso.user32.PostMessageW(pop["hwnd"], 0x0201, 1, lp); time.sleep(0.08)
            iso.user32.PostMessageW(pop["hwnd"], 0x0202, 0, lp)
            time.sleep(0.4)
            lines.append(">>> popup %d at (%d,%d) in %s -> still_open=%s" % (idx, px, py, pop["rect"], bool([w for w in iso.windows_on_desk(hdesk, pid) if w["vis"] and w["cls"] == "#32770" and w["title"] == ""])))
    elif cmd == "typeedit":
        # typeedit:X,Y:TEXT -> clear Edit and type characters with WM_CHAR (triggers EN_CHANGE)
        xy, _, text = arg.partition(":")
        cx, cy = [int(v) for v in xy.split(",")]
        kids = iso.children(hwnd); ox, oy = iso.origin_of(hwnd)
        k, tx, ty = iso.locate(kids, ox, oy, cx, cy)
        if not k or k["cls"] != "Edit":
            lines.append(">>> typeedit %s -> control %s class=%s" % (xy, k and k["hwnd"], k and k["cls"]))
        else:
            buf = ctypes.create_unicode_buffer("")
            iso.user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
            iso.user32.SendMessageW.restype = ctypes.c_ssize_t
            iso.user32.SendMessageW(k["hwnd"], 0x000C, 0, ctypes.addressof(buf))
            time.sleep(0.15)
            for ch in text:
                iso.user32.SendMessageW(k["hwnd"], 0x0102, ord(ch), 0)  # WM_CHAR
                time.sleep(0.05)
            time.sleep(0.2)
            rb = ctypes.create_unicode_buffer(64)
            iso.user32.SendMessageW(k["hwnd"], 0x000D, 64, ctypes.addressof(rb))
            lines.append(">>> typeedit %s = %r -> edit now %r" % (xy, text, rb.value))
    elif cmd == "setedit":
        # setedit:X,Y:TEXT  -> WM_SETTEXT on the Edit control under client point
        xy, _, text = arg.partition(":")
        cx, cy = [int(v) for v in xy.split(",")]
        kids = iso.children(hwnd); ox, oy = iso.origin_of(hwnd)
        k, tx, ty = iso.locate(kids, ox, oy, cx, cy)
        if not k or k["cls"] != "Edit":
            lines.append(">>> setedit %s -> control %s class=%s" % (xy, k and k["hwnd"], k and k["cls"]))
        else:
            buf = ctypes.create_unicode_buffer(text)
            iso.user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
            iso.user32.SendMessageW.restype = ctypes.c_ssize_t
            iso.user32.SendMessageW(k["hwnd"], 0x000C, 0, ctypes.addressof(buf))
            time.sleep(0.2)
            # simulate EN_CHANGE notification to the parent (WM_SETTEXT alone does not send it)
            iso.user32.GetParent.restype = ctypes.c_void_p
            iso.user32.GetParent.argtypes = [ctypes.c_void_p]
            iso.user32.GetDlgCtrlID.argtypes = [ctypes.c_void_p]
            parent = iso.user32.GetParent(k["hwnd"]); cid = iso.user32.GetDlgCtrlID(k["hwnd"])
            iso.user32.PostMessageW(parent, 0x0111, (0x0300 << 16) | (cid & 0xFFFF), k["hwnd"])
            time.sleep(0.2)
            lines.append(">>> setedit %s = %r (hwnd=%s) EN_CHANGE -> parent=%s id=%d" % (xy, text, k["hwnd"], parent, cid))

time.sleep(tail)
try: script.unload()
except Exception: pass
session.detach()
text = "\n".join(lines)
open(out, "w", encoding="utf-8").write(text)
print("pid", pid, "lines", len(lines))
for l in lines:
    if "CreateFile" in l: continue
    print(l[:300])
