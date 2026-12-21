"""Direct HID probe for Redragon KS104 vendor collection (read-only / explicit ops).
usage: probe_hid.py [op ...]
ops:
  query            -> 05 81 query, print reply
  b6               -> read b6 block (via 05 83 b6), print summary
  b8               -> try read b8 block via 05 88 b8
  d4               -> read d4 block (via 05 84 d4), print head
  b6p:N            -> read b6 with byte3=N (probe sub-index/profile)
  raw:XX XX ...    -> SetFeature 0x05 payload then GetFeature 0x06/0x05 as given prefix
"""
import sys, time
import hid

VID, PID = 0x258A, 0x0049


def find_vendor():
    for d in hid.enumerate(VID, PID):
        if d.get("usage_page") == 0xFF00 and d.get("usage") == 0x01:
            return d
    for d in hid.enumerate(VID, PID):
        if d.get("usage_page") == 0xFF00:
            return d
    return None


def main():
    info = find_vendor()
    if not info:
        print("vendor collection not found")
        return
    print("dev:", info["path"].decode(errors="replace") if isinstance(info["path"], bytes) else info["path"], "usage_page", hex(info.get("usage_page", 0)))
    dev = hid.device()
    dev.open_path(info["path"])
    dev.set_nonblocking(1)

    for op in sys.argv[1:]:
        if op == "query":
            dev.send_feature_report([0x05, 0x05, 0x81, 0, 0, 0, 0, 0, 0])
            time.sleep(0.05)
            r = dev.get_feature_report(0x05, 8)
            print("query reply:", " ".join("%02x" % b for b in r))
        elif op.startswith("b6p:"):
            n = int(op.split(":")[1], 0)
            dev.send_feature_report([0x05, 0x83, 0xb6, n, 0, 0, 0])
            time.sleep(0.08)
            r = dev.get_feature_report(0x06, 1032)
            print("b6[%d] reply cmd=%02x b3=%02x len=%d head=%s" % (n, r[1], r[3], len(r), " ".join("%02x" % b for b in r[0x10:0x2c])))
        elif op == "b6":
            dev.send_feature_report([0x05, 0x83, 0xb6, 0, 0, 0, 0])
            time.sleep(0.08)
            r = dev.get_feature_report(0x06, 1032)
            print("b6 len", len(r), "head", " ".join("%02x" % b for b in r[:8]))
            print("  hdr 0x10:", " ".join("%02x" % b for b in r[0x10:0x26]))
            print("  groups 0x26:", " ".join("%02x" % b for b in r[0x26:0x4e]))
            print("  rest 0x4e:", " ".join("%02x" % b for b in r[0x4e:0x70]))
            print("  tail 0x80:", " ".join("%02x" % b for b in r[0x80:0x98]))
        elif op in ("b8", "d4"):
            blk = 0xB8 if op == "b8" else 0xD4
            dev.send_feature_report([0x05, 0x80 | blk, blk, 0, 0, 0, 0])
            time.sleep(0.08)
            r = dev.get_feature_report(0x06, 1032)
            print(op, "len", len(r), "head", " ".join("%02x" % b for b in r[:12]), "cmd=%02x ok=%s" % (r[1], r[1] == (0x80 | blk)))
            if op == "b8":
                print("  row1:", " ".join("%02x" % b for b in r[0x1d:0x1d + 21]))
            else:
                print("  recs:", " ".join("%02x" % b for b in r[8:8 + 48]))
        elif op.startswith("raw:"):
            data = [int(x, 16) for x in op[4:].split()]
            dev.send_feature_report([0x05] + data)
            time.sleep(0.08)
            r = dev.get_feature_report(0x06 if (len(data) > 1 and data[1] >= 0x80 and data[1] not in (0x81,)) else 0x05, 1032 if (len(data) > 1 and data[1] >= 0x80 and data[1] != 0x81) else 8)
            print("raw reply len", len(r), ":", " ".join("%02x" % b for b in r[:40]))
    dev.close()


if __name__ == "__main__":
    main()
