"""Listen to the 25A7:FA70 2.4G receiver's HID input collections and measure report timing.

Type on the keyboard while this runs; at the end it prints per-collection report counts, the
interval distribution (min / median / p95 / max) and every gap longer than 30 ms, plus the decoded
key-down edges from the boot-keyboard collections. Use it to tell whether keys are actually being
dropped on the wire (missing edges / long gaps) or whether the delay is elsewhere.

Usage: python -I tools/key_monitor.py [seconds] [logfile]
       python -I tools/key_monitor.py 30 captures/key_monitor.log
Read-only: opens the keyboard input collections for reading only and never writes to the device.
"""
import sys
import time
import hid

VID, PID = 0x25A7, 0xFA70
# Optional second device (the wireless mouse receiver on the neighbouring port): with --mouse it is
# listened to as well, so moving the mouse proves the reader itself is alive.
MOUSE_VID, MOUSE_PID = 0x248A, 0x1212
KEY_USAGE_NAMES = {0x04: 'a', 0x05: 'b', 0x06: 'c', 0x07: 'd', 0x08: 'e', 0x09: 'f', 0x0A: 'g',
                   0x0B: 'h', 0x0C: 'i', 0x0D: 'j', 0x0E: 'k', 0x0F: 'l', 0x10: 'm', 0x11: 'n',
                   0x12: 'o', 0x13: 'p', 0x14: 'q', 0x15: 'r', 0x16: 's', 0x17: 't', 0x18: 'u',
                   0x19: 'v', 0x1A: 'w', 0x1B: 'x', 0x1C: 'y', 0x1D: 'z', 0x1E: '1', 0x1F: '2',
                   0x20: '3', 0x21: '4', 0x22: '5', 0x23: '6', 0x24: '7', 0x25: '8', 0x26: '9',
                   0x27: '0', 0x28: '\n', 0x2C: ' ', 0x2D: '-', 0x2E: '=', 0x2F: '[', 0x30: ']',
                   0x33: ';', 0x34: "'", 0x35: '`', 0x36: ',', 0x37: '.', 0x38: '/', 0x29: '<ESC>'}


def fmt_data(data):
    return ' '.join('%02x' % b for b in data)


def collection_label(d):
    up, u = d.get('usage_page', 0), d.get('usage', 0)
    if up == 0x0001 and u == 0x0006:
        return 'KBD(if%d)' % d.get('interface_number', -1)
    return 'up=%04x u=%04x(if%d)' % (up, u, d.get('interface_number', -1))


def decode_boot_payload(data):
    # 8 payload bytes: [modifiers, reserved, k1..k6]
    if len(data) == 9 and data[0] == 0x00:
        data = data[1:]
    if len(data) != 8:
        return None
    return data[0], set(k for k in data[2:8] if k)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    with_mouse = '--mouse' in sys.argv[1:]
    seconds = float(args[0]) if len(args) > 0 else 20.0
    logfile = args[1] if len(args) > 1 else None
    enum = hid.enumerate(VID, PID)
    if with_mouse:
        enum = enum + [dict(d, _alt=True) for d in hid.enumerate(MOUSE_VID, MOUSE_PID)]
    # keep only collections that expose input reports
    devs = []
    seen = set()
    for d in enum:
        up, u = d.get('usage_page', 0), d.get('usage', 0)
        if up == 0xFF02:  # feature-only vendor collection
            continue
        if d.get('_alt') and up == 0x0001 and u == 0x0080:
            continue
        key = (d['path'], up, u)
        if key in seen:
            continue
        seen.add(key)
        try:
            h = hid.device()
            h.open_path(d['path'])
            h.set_nonblocking(1)
            label = collection_label(d)
            if d.get('_alt'):
                label = 'MOUSE:' + label
            devs.append({'d': d, 'h': h, 'label': label, 'up': up, 'u': u, 'alt': bool(d.get('_alt')),
                         'reports': 0, 'times': [], 'prev_keys': None, 'edges': 0})
        except Exception as e:  # noqa
            print('open failed for %s: %s' % (collection_label(d), e))
    if not devs:
        raise SystemExit('no 25A7:FA70 input collections could be opened (is the 2.4G receiver plugged in?)')
    print('listening on %d collections for %.0fs ... type on the keyboard now' % (len(devs), seconds), flush=True)
    log = open(logfile, 'w', encoding='utf-8') if logfile else None
    t0 = time.perf_counter()
    deadline = t0 + seconds
    while time.perf_counter() < deadline:
        got_any = False
        for dev in devs:
            try:
                data = dev['h'].read(64, 0)
            except Exception:  # noqa
                continue
            if not data:
                continue
            got_any = True
            t = time.perf_counter() - t0
            data = bytes(data)
            dev['reports'] += 1
            dev['times'].append(t)
            line = '%8.3f  %-22s %s' % (t, dev['label'], fmt_data(data))
            note = ''
            if dev['up'] == 0x0001 and dev['u'] == 0x0006:
                dec = decode_boot_payload(data)
                if dec is not None:
                    mods, keys = dec
                    prev = dev['prev_keys']
                    if prev is not None:
                        down = keys - prev
                        up = prev - keys
                        if down:
                            dev['edges'] += len(down)
                            note = ' down=' + ','.join(KEY_USAGE_NAMES.get(k, '%02x' % k) for k in sorted(down))
                        if up:
                            note += ' up=' + ','.join('%02x' % k for k in sorted(up))
                    dev['prev_keys'] = keys
                    if mods:
                        note += ' mods=%02x' % mods
            if note:
                line += '   <-' + note
            print(line, flush=True)
            if log:
                log.write(line + '\n')
        if not got_any:
            time.sleep(0.0005)

    print('\n===== summary =====')
    all_times = []
    for dev in devs:
        ts = dev['times']
        all_times += [(t, dev['label']) for t in ts]
        print('%-22s reports=%d' % (dev['label'], len(ts)), end='')
        if len(ts) >= 2:
            gaps = sorted(b - a for a, b in zip(ts, ts[1:]))
            n = len(gaps)
            print('  interval ms: min=%.1f median=%.1f p95=%.1f max=%.1f  gaps>30ms=%d gaps>100ms=%d'
                  % (gaps[0] * 1000, gaps[n // 2] * 1000, gaps[int(n * 0.95)] * 1000, gaps[-1] * 1000,
                     sum(1 for g in gaps if g > 0.03), sum(1 for g in gaps if g > 0.1)), end='')
            if dev['up'] == 0x0001 and dev['u'] == 0x0006:
                print('  key_down_edges=%d' % dev['edges'], end='')
        print()
    all_times.sort()
    if len(all_times) >= 2:
        gaps = [b[0] - a[0] for a, b in zip(all_times, all_times[1:])]
        big = sorted(((g, a) for g, a, b in zip(gaps, all_times, all_times[1:]) if g > 0.03),
                     reverse=True)[:10]
        print('combined: reports=%d span=%.1fs  gaps>30ms=%d gaps>100ms=%d'
              % (len(all_times), all_times[-1][0], sum(1 for g in gaps if g > 0.03),
                 sum(1 for g in gaps if g > 0.1)))
        for g, (t, label) in big:
            print('  gap %.0f ms before %.3fs (%s)' % (g * 1000, t, label))
        key_devs = [d for d in devs if d['up'] == 0x0001 and d['u'] == 0x0006]
        print('(compare key_down_edges above with the characters you actually typed)')
        for d in key_devs:
            print('  %s: %d key-down edges' % (d['label'], d['edges']))
    if log:
        log.close()
        print('log saved to', logfile)


if __name__ == '__main__':
    main()
