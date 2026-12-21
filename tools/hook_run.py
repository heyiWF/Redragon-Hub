import frida, sys, time, json, os, io

proc = sys.argv[1] if len(sys.argv) > 1 else "KeyboardDrv.exe"
dur = float(sys.argv[2]) if len(sys.argv) > 2 else 5.0
out = sys.argv[3] if len(sys.argv) > 3 else None
js = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "hook_hid.js"), "r", encoding="utf-8").read()

session = frida.attach(proc)
script = session.create_script(js)
lines = []
def on_message(message, data):
    if message["type"] == "send":
        p = message["payload"]
        line = "[%s] %s" % (p["tag"], p["msg"])
        lines.append(line)
    else:
        lines.append("[frida] %s" % json.dumps(message, ensure_ascii=False))

script.on("message", on_message)
script.load()
time.sleep(dur)
try:
    script.unload()
except Exception:
    pass
session.detach()
text = "\n".join(lines)
print(text if len(text) < 12000 else text[:12000] + "\n... (%d lines)" % len(lines))
if out:
    with open(out, "w", encoding="utf-8") as f:
        f.write(text)
