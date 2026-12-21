import sys, time, ctypes
sys.path.insert(0, r"C:\Users\hector.liu\redragon-ks104\tools")
import iso
from ctypes import wintypes
pid = iso.find_testbed_pid(); h = iso.open_desk()
title = sys.argv[1]
out = sys.argv[2] if len(sys.argv) > 2 else None
target = None
for w in iso.windows_on_desk(h, pid):
    if w["title"] == title: target = w
if not target:
    print("not found"); sys.exit(1)
hwnd = target["hwnd"]; l0,t0,r0,b0 = target["rect"]
print("window", hwnd, target["cls"], repr(title), target["rect"])
ox, oy = l0, t0
for c in iso.children(hwnd):
    l,t,r,b = c["rect"]
    print("  hwnd=%-12s class=%-16s text=%-30r client=(%d,%d)-(%d,%d) vis=%s" % (c["hwnd"], c["cls"], c["text"][:40], l-ox, t-oy, r-ox, b-oy, c["vis"]))
if out:
    w,hh = r0-l0, b0-t0
    class BIH(ctypes.Structure):
        _fields_=[("biSize",wintypes.DWORD),("biWidth",wintypes.LONG),("biHeight",wintypes.LONG),("biPlanes",wintypes.WORD),("biBitCount",wintypes.WORD),("biCompression",wintypes.DWORD),("biSizeImage",wintypes.DWORD),("biXPelsPerMeter",wintypes.LONG),("biYPelsPerMeter",wintypes.LONG),("biClrUsed",wintypes.DWORD),("biClrImportant",wintypes.DWORD)]
    class BI(ctypes.Structure):
        _fields_=[("bmiHeader",BIH),("bmiColors",wintypes.DWORD*3)]
    hdc = iso.user32.GetWindowDC(hwnd); mdc = iso.gdi32.CreateCompatibleDC(hdc); bmp = iso.gdi32.CreateCompatibleBitmap(hdc, w, hh)
    iso.gdi32.SelectObject(mdc, bmp); ok = iso.user32.PrintWindow(hwnd, mdc, 2)
    bi = BI(); bi.bmiHeader.biSize = ctypes.sizeof(BIH); bi.bmiHeader.biWidth=w; bi.bmiHeader.biHeight=-hh; bi.bmiHeader.biPlanes=1; bi.bmiHeader.biBitCount=32
    buf = ctypes.create_string_buffer(w*hh*4)
    iso.gdi32.GetDIBits(mdc, bmp, 0, hh, buf, ctypes.byref(bi), 0)
    from PIL import Image
    Image.frombuffer("RGBA",(w,hh),buf,"raw","BGRA",0,1).convert("RGB").save(out)
    print("saved", out, (w,hh), ok)
