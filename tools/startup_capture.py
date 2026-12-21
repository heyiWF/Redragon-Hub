"""Kill + relaunch testbed on isolated desktop, attach frida ASAP, capture startup HID traffic."""
import sys, os, time, json
sys.path.insert(0, r"C:\Users\hector.liu\redragon-ks104\tools")
import iso, frida

out = sys.argv[1] if len(sys.argv) > 1 else r"C:\Users\hector.liu\redragon-ks104\captures\startup2.log"
dur = float(sys.argv[2]) if len(sys.argv) > 2 else 6.0
pid0 = iso.find_testbed_pid()
if pid0:
    kernel32 = iso.kernel32
    kernel32.TerminateProcess(kernel32.OpenProcess(0x0001, False, pid0), 0)
    print("killed", pid0); time.sleep(1.0)
pid = iso.launch()
lines = []
try:
    session = frida.attach(pid)
    js = open(r"C:\Users\hector.liu\redragon-ks104\tools\hook_hid.js", "r", encoding="utf-8").read()
    script = session.create_script(js)
    def on_message(m, d):
        if m["type"] == "send":
            p = m["payload"]; lines.append("[%s] %s" % (p["tag"], p["msg"]))
        else: lines.append("[frida] " + json.dumps(m)[:200])
    script.on("message", on_message)
    script.load()
    t0 = time.time()
    while time.time() - t0 < dur:
        time.sleep(0.2)
    script.unload(); session.detach()
except Exception as e:
    print("attach error:", e)
text = "\n".join(lines)
open(out, "w", encoding="utf-8").write(text)
print("lines", len(lines), "->", out)
for l in lines[:80]:
    if "SetFeature" in l or "GetFeature" in l or "WriteFile" in l or ">>>" in l:
        print(l[:160])
