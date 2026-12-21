"""Drive the driver's macro editor window (isolated desktop) with Frida HID capture.

usage: macro_exp.py <out.log> <actions>
actions separated by ';':
  wait:MS
  click:X,Y        left click in macro window (client coords)
  rclick:X,Y       right click in macro window
  dclick:X,Y
  menu             dump visible popup menus (#32768) and their items
  pick:ID          WM_COMMAND to menu owner with item id (hex ok) and close menu
  pickidx:N        click the N-th item of the first visible menu
  keys:TEXT        send WM_CHAR text to focused Edit of macro window (or dialog)
  settext:X,Y:TEXT set text of Edit control in macro window at client coords
  dump             list macro window children
  wins             list visible top-level windows of the driver
  mark:NAME
"""
import sys, os, time, json, ctypes, re
from ctypes import wintypes
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import iso

out = sys.argv[1]
spec = sys.argv[2] if len(sys.argv) > 2 else ""

pid = iso.find_testbed_pid()
if not pid:
    raise SystemExit("testbed driver not running")
hdesk = iso.open_desk()

user32 = iso.user32
user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
user32.SendMessageW.restype = ctypes.c_ssize_t
user32.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
user32.GetMenu.argtypes = [ctypes.c_void_p]; user32.GetMenu.restype = ctypes.c_void_p
user32.GetSubMenu.argtypes = [ctypes.c_void_p, ctypes.c_int]; user32.GetSubMenu.restype = ctypes.c_void_p
user32.GetMenuItemCount.argtypes = [ctypes.c_void_p]
user32.GetMenuItemID.argtypes = [ctypes.c_void_p, ctypes.c_int]
user32.GetMenuStringW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint]
user32.GetMenuItemRect.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint, ctypes.POINTER(wintypes.RECT)]
user32.GetMenuItemRect.restype = wintypes.BOOL

def find_win(title):
    for w in iso.windows_on_desk(hdesk, pid):
        if w["title"] == title:
            return w
    return None

def macro_win():
    return find_win("OemDrvMacroTopWindow")

def send_mouse(hwnd, cx, cy, down=0x0201, up=0x0202, move=0x0200, wparam=1):
    ox, oy = iso.origin_of(hwnd)
    kids = iso.children(hwnd)
    k, tx, ty = iso.locate(kids, ox, oy, cx, cy)
    tgt = k["hwnd"] if k else hwnd
    lx, ly = tx - (k["rect"][0] if k else ox), ty - (k["rect"][1] if k else oy)
    lp = ((ly & 0xFFFF) << 16) | (lx & 0xFFFF)
    user32.PostMessageW(tgt, move, 0, lp)
    user32.PostMessageW(tgt, down, wparam, lp); time.sleep(0.06)
    user32.PostMessageW(tgt, up, 0, lp)
    return "hwnd=%s class=%s local(%d,%d)" % (tgt, k["cls"] if k else "?", lx, ly)

def dump_menu(hwnd, hmenu, depth=0, lines=None):
    if lines is None: lines = []
    if not hmenu: return lines
    n = user32.GetMenuItemCount(hmenu)
    for i in range(n):
        buf = ctypes.create_unicode_buffer(256)
        user32.GetMenuStringW(hmenu, i, buf, 256, 0x400)
        mid = user32.GetMenuItemID(hmenu, i)
        r = wintypes.RECT()
        ok = user32.GetMenuItemRect(None, hmenu, i, ctypes.byref(r))
        lines.append("%s  [%d] id=%s text=%r rect=%s" % ("  "*depth, i, hex(mid & 0xffffffff) if mid != -1 else "sub", buf.value, (r.left,r.top,r.right,r.bottom) if ok else None))
        sub = user32.GetSubMenu(hmenu, i)
        if sub: dump_menu(hwnd, sub, depth+1, lines)
    return lines

def visible_menus():
    res = []
    for w in iso.windows_on_desk(hdesk):
        if w["cls"] == "#32768" and w["vis"]:
            res.append(w)
    return res

session = None; script = None; lines = []
if not os.environ.get("NO_HOOK"):
    import frida
    session = frida.attach(pid)
    script = session.create_script(open(os.path.join(HERE, "hook_hid.js"), encoding="utf-8").read())
    def on_message(message, data):
        if message["type"] == "send":
            p = message["payload"]
            lines.append("[%6d ms][%s] %s" % (p.get("t", 0), p["tag"], p["msg"]))
        else:
            lines.append("[frida] %s" % json.dumps(message, ensure_ascii=False))
    script.on("message", on_message)
    script.load(); time.sleep(0.4)

def save():
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

for item in [s.strip() for s in spec.split(";") if s.strip()]:
    cmd, _, arg = item.partition(":")
    try:
        if cmd == "wait":
            time.sleep(int(arg)/1000.0)
        elif cmd in ("click", "rclick", "dclick"):
            mw = macro_win()
            cx, cy = [int(v) for v in arg.split(",")]
            if cmd == "click": info = send_mouse(mw["hwnd"], cx, cy, 0x0201, 0x0202, 0x0200, 1)
            elif cmd == "rclick": info = send_mouse(mw["hwnd"], cx, cy, 0x0204, 0x0205, 0x0200, 2)
            else:
                info = send_mouse(mw["hwnd"], cx, cy, 0x0201, 0x0202, 0x0200, 1); time.sleep(0.05)
                info += " / " + send_mouse(mw["hwnd"], cx, cy, 0x0203, 0x0202, 0x0200, 1)
            lines.append(">>> %s %s -> %s" % (cmd, arg, info)); time.sleep(0.5)
        elif cmd == "menu":
            ms = visible_menus()
            lines.append(">>> menu: %d visible" % len(ms))
            for w in ms:
                hm = user32.SendMessageW(w["hwnd"], 0x01E1, 0, 0)  # MN_GETHMENU
                lines.append("   menu hwnd=%s rect=%s hmenu=%s" % (w["hwnd"], w["rect"], hm))
                for l in dump_menu(w["hwnd"], hm): lines.append("   " + l)
        elif cmd == "pick":
            ms = visible_menus()
            mid = int(arg, 0)
            if ms:
                w = ms[0]
                hm = user32.SendMessageW(w["hwnd"], 0x01E1, 0, 0)
                # owner of popup menu: use GW_OWNER
                owner = user32.GetWindow(w["hwnd"], 4) or macro_win()["hwnd"]
                lines.append(">>> pick id=%s menu_owner=%s" % (hex(mid), owner))
                user32.PostMessageW(w["hwnd"], 0x0100, 0x1B, 0)  # ESC
                user32.PostMessageW(owner, 0x0111, mid & 0xffff, 0)
            else:
                lines.append(">>> pick %s: no visible menu" % arg)
            time.sleep(0.6)
        elif cmd == "pickidx":
            ms = visible_menus(); idx = int(arg)
            if ms:
                w = ms[0]; hm = user32.SendMessageW(w["hwnd"], 0x01E1, 0, 0)
                r = wintypes.RECT(); ok = user32.GetMenuItemRect(w["hwnd"], hm, idx, ctypes.byref(r))
                lines.append(">>> pickidx %d itemrect=%s" % (idx, (r.left,r.top,r.right,r.bottom) if ok else None))
                if ok:
                    px, py = (r.left+r.right)//2 - w["rect"][0], (r.top+r.bottom)//2 - w["rect"][1]
                    lp = ((py & 0xFFFF) << 16) | (px & 0xFFFF)
                    user32.PostMessageW(w["hwnd"], 0x0200, 0, lp)
                    user32.PostMessageW(w["hwnd"], 0x0201, 1, lp); time.sleep(0.08)
                    user32.PostMessageW(w["hwnd"], 0x0202, 0, lp)
            else:
                lines.append(">>> pickidx: no visible menu")
            time.sleep(0.6)
        elif cmd == "keys":
            # send WM_CHAR to focused control of the active dialog of this process
            # find topmost visible #32770 owned by process (dialog) other than main/macro
            targets = []
            for w in iso.windows_on_desk(hdesk, pid):
                if w["vis"] and w["cls"] in ("#32770", "Edit") and w["title"] not in ("Redragon KS104", "OemDrvMacroTopWindow"):
                    targets.append(w)
            lines.append(">>> keys targets=%s" % [(w["cls"], w["title"], w["rect"]) for w in targets])
            tgt = None
            for w in targets:
                for c in iso.children(w["hwnd"]):
                    if c["cls"] == "Edit" and c["vis"]: tgt = c["hwnd"]
                if tgt is None and w["cls"] == "Edit": tgt = w["hwnd"]
            if tgt:
                for ch in arg:
                    user32.SendMessageW(tgt, 0x0102, ord(ch), 0)
                    time.sleep(0.03)
                buf = ctypes.create_unicode_buffer(256)
                user32.SendMessageW(tgt, 0x000D, 256, ctypes.addressof(buf))
                lines.append(">>> keys %r -> edit=%r" % (arg, buf.value))
            else:
                lines.append(">>> keys: no edit found")
            time.sleep(0.3)
        elif cmd == "settext":
            xy, _, text = arg.partition(":")
            cx, cy = [int(v) for v in xy.split(",")]
            # search all visible windows of process for Edit under screen point
            hit = None
            for w in iso.windows_on_desk(hdesk, pid):
                if not w["vis"]: continue
                ox, oy = iso.origin_of(w["hwnd"])
                for c in iso.children(w["hwnd"]):
                    l,t,r,b = c["rect"]
                    if c["vis"] and c["cls"] == "Edit" and l <= ox+cx < r and t <= oy+cy < b:
                        hit = c; break
                if hit: break
            if hit:
                buf = ctypes.create_unicode_buffer(text)
                user32.SendMessageW(hit["hwnd"], 0x000C, 0, ctypes.addressof(buf)); time.sleep(0.15)
                # EN_CHANGE to parent
                parent = user32.GetParent(hit["hwnd"]); cid = user32.GetDlgCtrlID(hit["hwnd"])
                user32.PostMessageW(parent, 0x0111, (0x0300 << 16) | (cid & 0xFFFF), hit["hwnd"])
                lines.append(">>> settext %s=%r hwnd=%s parent=%s id=%s" % (xy, text, hit["hwnd"], parent, cid))
            else:
                lines.append(">>> settext: no edit at %s" % xy)
            time.sleep(0.3)
        elif cmd == "dump":
            mw = macro_win()
            lines.append(">>> dump macro window %s rect=%s" % (mw["hwnd"], mw["rect"]))
            ox, oy = iso.origin_of(mw["hwnd"])
            for c in iso.children(mw["hwnd"]):
                l,t,r,b = c["rect"]
                lines.append("   %s %s %r (%d,%d)-(%d,%d) %s" % (c["hwnd"], c["cls"], c["text"], l-ox,t-oy,r-ox,b-oy, "vis" if c["vis"] else "hid"))
        elif cmd == "popup":
            # click at local (x,y) in the driver's custom popup (#32770 untitled, not main/macro)
            cx, cy = [int(v) for v in arg.split(",")]
            pops = [w for w in iso.windows_on_desk(hdesk, pid) if w["vis"] and w["cls"] == "#32770" and w["title"] == "" and w["hwnd"] not in (find_win("Redragon KS104")["hwnd"], macro_win()["hwnd"])]
            if not pops:
                lines.append(">>> popup %s: none" % arg)
            else:
                w = pops[0]; lp = ((cy & 0xFFFF) << 16) | (cx & 0xFFFF)
                user32.PostMessageW(w["hwnd"], 0x0200, 0, lp)
                user32.PostMessageW(w["hwnd"], 0x0201, 1, lp); time.sleep(0.08)
                user32.PostMessageW(w["hwnd"], 0x0202, 0, lp)
                lines.append(">>> popup %s -> %s rect=%s" % (arg, w["hwnd"], w["rect"]))
            time.sleep(0.7)
        elif cmd == "popupmove":
            cx, cy = [int(v) for v in arg.split(",")]
            pops = [w for w in iso.windows_on_desk(hdesk, pid) if w["vis"] and w["cls"] == "#32770" and w["title"] == "" and w["hwnd"] not in (find_win("Redragon KS104")["hwnd"], macro_win()["hwnd"])]
            if pops:
                lp = ((cy & 0xFFFF) << 16) | (cx & 0xFFFF)
                user32.PostMessageW(pops[0]["hwnd"], 0x0200, 0, lp)
                lines.append(">>> popupmove %s" % arg)
            time.sleep(0.3)
        elif cmd == "msgset":
            w = find_win("OemDrvMsgTopWindow")
            if not w:
                lines.append(">>> msgset: no msg window")
            else:
                hit = None
                for c in iso.children(w["hwnd"]):
                    if c["cls"] == "Edit": hit = c
                if hit:
                    buf = ctypes.create_unicode_buffer(arg)
                    user32.SendMessageW(hit["hwnd"], 0x000C, 0, ctypes.addressof(buf)); time.sleep(0.15)
                    parent = user32.GetParent(hit["hwnd"]); cid = user32.GetDlgCtrlID(hit["hwnd"])
                    user32.PostMessageW(parent, 0x0111, (0x0300 << 16) | (cid & 0xFFFF), hit["hwnd"])
                    lines.append(">>> msgset %r hwnd=%s" % (arg, hit["hwnd"]))
                else:
                    lines.append(">>> msgset: no edit in msg window")
            time.sleep(0.3)
        elif cmd == "msgbtn":
            w = find_win("OemDrvMsgTopWindow")
            if not w:
                lines.append(">>> msgbtn: no msg window")
            else:
                cx, cy = [int(v) for v in arg.split(",")]
                ox, oy = iso.origin_of(w["hwnd"])
                k, tx, ty = iso.locate(iso.children(w["hwnd"]), ox, oy, cx, cy)
                if k:
                    user32.PostMessageW(k["hwnd"], 0x00F5, 0, 0)
                    lines.append(">>> msgbtn %s -> %s %s" % (arg, k["hwnd"], k["cls"]))
                else:
                    lines.append(">>> msgbtn %s: nothing" % arg)
            time.sleep(0.6)
        elif cmd == "wins":
            for w in iso.windows_on_desk(hdesk, pid):
                if w["vis"] and w["cls"] != "tooltips_class32":
                    lines.append("   win %s %s %r %s" % (w["hwnd"], w["cls"], w["title"], w["rect"]))
        elif cmd == "mark":
            lines.append(">>> mark %s" % arg)
    except Exception as e:
        lines.append(">>> %s ERROR %r" % (item, e))
    save()

save()
try:
    if session: session.detach()
except Exception: pass
print("\n".join(lines[-60:]))
