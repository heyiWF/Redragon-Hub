"""Attach HID hook to the testbed driver on the isolated desktop, click main-window client point(s), log traffic.

usage: iso_hook_click.py <out.log> "X,Y;X,Y;..." [wait_ms_after_each=1500]
"""
import sys, os, time, json, ctypes
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import frida, iso

out = sys.argv[1]
pts = [tuple(int(v) for v in p.split(",")) for p in sys.argv[2].split(";") if p.strip()]
wait_ms = int(sys.argv[3]) if len(sys.argv) > 3 else 1500

pid = iso.find_testbed_pid(); h = iso.open_desk()
if not pid: raise SystemExit("testbed driver not running")
d = iso.find_dialog(h, pid); hwnd = d["hwnd"]
if not hwnd: raise SystemExit("dialog not found")

def click(cx, cy, raw=True):
    kids = iso.children(hwnd); ox, oy = iso.origin_of(hwnd)
    k, tx, ty = iso.locate(kids, ox, oy, cx, cy)
    if not k: return "no control at %d,%d" % (cx, cy)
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
script.load(); time.sleep(0.4)

for (cx, cy) in pts:
    info = click(cx, cy)
    lines.append(">>> click %d,%d -> %s" % (cx, cy, info))
    time.sleep(wait_ms / 1000.0)

try: script.unload()
except Exception: pass
session.detach()
with open(out, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("wrote", out, len(lines), "lines")
