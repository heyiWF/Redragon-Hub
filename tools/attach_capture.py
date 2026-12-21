"""Attach Frida to running testbed driver (isolated desktop) with a hook script and run UI actions while capturing.

usage: attach_capture.py LOG [script] [action ...]
actions: wait:MS | click:X,Y | mark:NAME
"""
import sys, os, time, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import frida, iso

log_path = sys.argv[1]
script_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "hook_24g.js")
actions = sys.argv[3:] or ["wait:1000", "click:637,574", "wait:2500"]

pid = iso.find_testbed_pid()
if not pid:
    raise SystemExit("testbed driver not running")
h = iso.open_desk()
d = iso.find_dialog(h, pid)
hwnd = d["hwnd"] if d else None

def click(cx, cy):
    kids = iso.children(hwnd); ox, oy = iso.origin_of(hwnd)
    k, tx, ty = iso.locate(kids, ox, oy, cx, cy)
    if not k:
        return "no control at %d,%d" % (cx, cy)
    rx, ry = tx - k["rect"][0], ty - k["rect"][1]
    if k["cls"] == "Button":
        iso.user32.PostMessageW(k["hwnd"], 0x00F5, 0, 0)
    else:
        lp = (ry << 16) | (rx & 0xFFFF)
        iso.user32.PostMessageW(k["hwnd"], 0x0200, 0, lp)
        iso.user32.PostMessageW(k["hwnd"], 0x0201, 1, lp); time.sleep(0.06)
        iso.user32.PostMessageW(k["hwnd"], 0x0202, 0, lp)
    return "hwnd=%s class=%s text=%r local(%d,%d)" % (k["hwnd"], k["cls"], k["text"], rx, ry)

lines = []
session = frida.attach(pid)
script = session.create_script(open(script_path, encoding="utf-8").read())

def on_message(message, data):
    if message["type"] == "send":
        p = message["payload"]
        lines.append("[%6dms] %-14s %s" % (p.get("t", 0), p["tag"], p["msg"]))
    else:
        lines.append("[frida] " + json.dumps(message, ensure_ascii=False)[:300])

script.on("message", on_message)
script.load()
lines.append(">>> attached pid %d" % pid)
for a in actions:
    if a.startswith("wait:"):
        time.sleep(int(a.split(":")[1]) / 1000.0)
    elif a.startswith("click:"):
        x, y = [int(v) for v in a.split(":")[1].split(",")]
        lines.append(">>> click %d,%d -> %s" % (x, y, click(x, y)))
        time.sleep(0.15)
    elif a.startswith("mark:"):
        lines.append(">>> " + a.split(":", 1)[1])
open(log_path, "w", encoding="utf-8").write("\n".join(lines))
print("\n".join(l for l in lines if ">>>" in l or "frida" in l.lower()))
print("total lines:", len(lines))
script.unload(); session.detach()
