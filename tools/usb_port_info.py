r"""Print USB speed and interrupt-endpoint bInterval for the 25A7:FA70 receiver by querying the
root hub it is attached to (IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX).

Usage: python -I tools/usb_port_info.py [hub-instance] [port]
Default hub/port are the ones currently hosting USB\VID_25A7&PID_FA70 (root hub 4&2b59d2f3, port 3).
Needs an elevated shell to open the root hub; prints the Win32 error otherwise.
"""
import ctypes
import sys
from ctypes import wintypes

IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = 0x00220448
IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION = 0x00220410
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 1
FILE_SHARE_WRITE = 2
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

SPEED = {0: "Low (1.5 Mbps)", 1: "Full (12 Mbps)", 2: "High (480 Mbps)", 3: "SuperSpeed (5 Gbps)",
         4: "SuperSpeedPlus (10 Gbps)"}
EP_TYPE = {0: "control", 1: "iso", 2: "bulk", 3: "interrupt"}

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.restype = wintypes.HANDLE
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k32.DeviceIoControl.restype = wintypes.BOOL
k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                ctypes.c_void_p]
k32.CloseHandle.argtypes = [wintypes.HANDLE]


def query(conn_index, n_pipes=32):
    hub = r"\\?\USB#ROOT_HUB30#%s#{f18a0e88-c30c-11d0-8815-00a0c906bed8}" % HUB
    h = k32.CreateFileW(hub, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE_VALUE or not h:
        hub = r"\\.\USB#ROOT_HUB30#%s" % HUB
        h = k32.CreateFileW(hub, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE_VALUE or not h:
        print("CreateFileW(%s) failed: %d (%s)" % (hub, ctypes.get_last_error(),
              ctypes.FormatError(ctypes.get_last_error())))
        return None
    try:
        buf = ctypes.create_string_buffer(36 + n_pipes * 12)
        ctypes.memmove(buf, ctypes.byref(wintypes.ULONG(conn_index)), 4)
        ret = wintypes.DWORD()
        ok = k32.DeviceIoControl(h, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, buf, len(buf),
                                 buf, len(buf), ctypes.byref(ret), None)
        if not ok:
            print("IOCTL failed: %d (%s)" % (ctypes.get_last_error(),
                  ctypes.FormatError(ctypes.get_last_error())))
            return None
        raw = buf.raw
        return raw
    finally:
        k32.CloseHandle(h)


def parse(raw):
    import struct
    conn_index, = struct.unpack_from("<I", raw, 0)
    dev = raw[4:22]
    bLength, bType, bcdUSB, bClass, bSub, bProto, bMax0, vid, pid, bcdDev, im, ip, iser, ncfg = \
        struct.unpack_from("<BBHHHBBH H HBBB B".replace(" ", ""), dev, 0)
    cur_cfg = raw[22]
    speed = raw[23]
    is_hub = raw[24]
    dev_addr, = struct.unpack_from("<H", raw, 26)
    n_pipes, = struct.unpack_from("<I", raw, 28)
    status, = struct.unpack_from("<I", raw, 32)
    print("port %d: %04X:%04X bcdUSB=%04X bcdDevice=%04X bMaxPacket0=%d speed=%s addr=%d hub=%d cfg=%d status=%d open_pipes=%d"
          % (conn_index, vid, pid, bcdUSB, bcdDev, bMax0, SPEED.get(speed, speed), dev_addr, is_hub,
             cur_cfg, status, n_pipes))
    for stride in (12, 11):
        ok = n_pipes > 0 and raw[36] == 7 and all(
            raw[36 + i * stride] == 7 for i in range(n_pipes))
        if ok:
            break
    else:
        stride = 12
    for i in range(n_pipes):
        off = 36 + i * stride
        bLen, dType, addr, attr = raw[off], raw[off + 1], raw[off + 2], raw[off + 3]
        wMax, = struct.unpack_from("<H", raw, off + 4)
        bInterval = raw[off + 6]
        ep_type = EP_TYPE.get(attr & 3, attr & 3)
        direction = "IN" if addr & 0x80 else "OUT"
        if ep_type == "interrupt":
            if speed == 2:  # high speed: microframes
                interval = (2 ** (bInterval - 1)) * 0.125
                interval_txt = "%.3g ms (%d x 125us)" % (interval, 2 ** (bInterval - 1))
            else:
                interval_txt = "%d ms" % bInterval
        else:
            interval_txt = "-"
        print("  pipe %d: %s ep=0x%02X %s maxPacket=%d bInterval=%d -> %s (len=%d type=0x%02X)"
              % (i, ep_type, addr, direction, wMax, bInterval, interval_txt, bLen, dType))


if __name__ == "__main__":
    HUB = sys.argv[1] if len(sys.argv) > 1 else "4&2b59d2f3&0&0"
    PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    raw = query(PORT)
    if raw:
        try:
            parse(raw)
        except Exception as e:  # noqa
            print("parse error:", e)
            print(raw[:64].hex(" "))
