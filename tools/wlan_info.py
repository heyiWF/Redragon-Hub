"""Print the current Wi-Fi connection's band / channel / PHY type (no elevation needed).

Usage: python -I tools/wlan_info.py
"""
import ctypes
from ctypes import wintypes


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8)]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [("InterfaceGuid", GUID), ("strInterfaceDescription", wintypes.WCHAR * 256),
                ("isState", wintypes.BOOL)]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", wintypes.DWORD), ("dwIndex", wintypes.DWORD),
                ("InterfaceInfo", WLAN_INTERFACE_INFO * 1)]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", wintypes.ULONG), ("ucSSID", ctypes.c_ubyte * 32)]


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("dot11Ssid", DOT11_SSID),
                ("dot11BssType", wintypes.DWORD),
                ("dot11Bssid", ctypes.c_ubyte * 6),
                ("dot11PhyType", wintypes.DWORD),
                ("uDot11PhyIndex", wintypes.ULONG),
                ("wlanSignalQuality", wintypes.ULONG),
                ("ulRxRate", wintypes.ULONG),
                ("ulTxRate", wintypes.ULONG)]


class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("bSecurityEnabled", wintypes.BOOL),
                ("bOneXEnabled", wintypes.BOOL),
                ("dot11AuthAlgorithm", wintypes.DWORD),
                ("dot11CipherAlgorithm", wintypes.DWORD)]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("isState", wintypes.DWORD),
                ("strProfileName", wintypes.WCHAR * 256),
                ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
                ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES)]


PHY = {0: "unknown", 1: "FHSS", 2: "DSSS", 3: "IR", 4: "OFDM(11a)", 5: "HR-DSSS", 6: "ERP(11g)",
       7: "HT(11n)", 8: "VHT(11ac)", 9: "DMG", 10: "HE(11ax)", 11: "EHT(11be)"}


def band(freq_khz):
    if not freq_khz:
        return "?"
    mhz = freq_khz / 1000.0
    if 2400 <= mhz < 2500:
        return "2.4GHz (ch %d)" % ((int(round((mhz - 2407) / 5)), 14)[mhz == 2484])
    if 5150 <= mhz < 5895:
        return "5GHz (ch %d)" % ((int(round((mhz - 5000) / 5)), 0)[mhz == 5935])
    if 5925 <= mhz < 7125:
        return "6GHz (ch %d)" % int(round((mhz - 5950) / 5) + 1)
    return "%.0f MHz" % mhz


def main():
    wlan = ctypes.WinDLL("wlanapi")
    handle = wintypes.HANDLE()
    neg = wintypes.DWORD()
    rc = wlan.WlanOpenHandle(2, None, ctypes.byref(neg), ctypes.byref(handle))
    if rc != 0:
        print("WlanOpenHandle failed:", rc)
        return
    plist = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
    rc = wlan.WlanEnumInterfaces(handle, None, ctypes.byref(plist))
    if rc != 0:
        print("WlanEnumInterfaces failed:", rc)
        return
    n = plist.contents.dwNumberOfItems
    arr = ctypes.cast(ctypes.addressof(plist.contents.InterfaceInfo),
                      ctypes.POINTER(WLAN_INTERFACE_INFO))
    for i in range(n):
        info = arr[i]
        print("interface:", info.strInterfaceDescription, "state=", info.isState)
        if not info.isState:
            continue
        pdata = ctypes.c_void_p()
        size = wintypes.DWORD()
        rc = wlan.WlanQueryInterface(handle, ctypes.byref(info.InterfaceGuid), 4, None,
                                     ctypes.byref(size), ctypes.byref(pdata), None)
        if rc != 0:
            print("  WlanQueryInterface(current_connection) failed:", rc)
            continue
        ca = ctypes.cast(pdata, ctypes.POINTER(WLAN_CONNECTION_ATTRIBUTES)).contents
        a = ca.wlanAssociationAttributes
        ssid_len = min(a.dot11Ssid.uSSIDLength, 32)
        ssid = bytes(a.dot11Ssid.ucSSID[:ssid_len]).decode("utf-8", "replace")
        print("  SSID:", ssid)
        print("  PHY:", PHY.get(a.dot11PhyType, a.dot11PhyType),
              "| signal:", a.wlanSignalQuality, "% | rx/tx rate:", a.ulRxRate, "/", a.ulTxRate,
              "kbps")
        wlan.WlanFreeMemory(pdata)
    wlan.WlanFreeMemory(plist)
    wlan.WlanCloseHandle(handle, None)


if __name__ == "__main__":
    main()
