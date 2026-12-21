'use strict';
// Trace HID/device I/O in KeyboardDrv.exe with handle->path mapping (works for any VID/PID).
const MAXB = 1100;
function hex(p, n) {
  try {
    const b = new Uint8Array(p.readByteArray(Math.min(n, MAXB)));
    const s = [];
    for (let i = 0; i < b.length; i++) s.push(b[i].toString(16).padStart(2, '0'));
    return s.join(' ');
  } catch (e) { return '<read err ' + e + '>'; }
}
let seq = 0; const t0 = Date.now();
function log(tag, msg) { send({ tag: tag, seq: seq++, t: Date.now() - t0, msg: msg }); }
let btCount = 0;
function bt(ctx) {
  try { return Thread.backtrace(ctx, Backtracer.ACCURATE).slice(0, 5).map(a => a.sub(Process.getModuleByName('KeyboardDrv.exe').base).toString()).join(','); }
  catch (e) { return ''; }
}

const G = Module.getGlobalExportByName;
const handles = {};
let fileNameCalls = 0;

for (const fn of ['CreateFileW', 'CreateFileA']) {
  Interceptor.attach(G(fn), {
    onEnter(args) {
      let name = '';
      try { name = args[0].isNull() ? '<null>' : (fn.endsWith('W') ? args[0].readUtf16String() : args[0].readCString()); } catch (e) { name = '<err>'; }
      this.name = name || '';
      this.want = /hid#|vid_|\\\\\?\\|^\\\\\.\\/i.test(this.name);
      this.all = fileNameCalls++ < 60;
      this.fn = fn;
    },
    onLeave(ret) {
      const r = ret.toString();
      const ok = !/^0xffffffffffffffff$|^0xffffffff$|^0x0$/.test(r);
      if (this.want || this.all) {
        log(this.fn, 'ret=' + r + ' ' + this.name.slice(0, 180));
        if (ok) handles[r] = this.name;
      }
    }
  });
}

for (const fn of ['WriteFile', 'ReadFile']) {
  Interceptor.attach(G(fn), {
    onEnter(args) {
      const h = args[0].toString();
      if (!(h in handles)) return;
      const n = args[2].toInt32();
      if (n <= 0 || n > 2000) return;
      this.hit = true; this.h = h; this.buf = args[1]; this.len = n;
    },
    onLeave(ret) {
      if (!this.hit) return;
      log(fn, 'h=' + this.h + ' ret=' + ret + ' len=' + this.len + ' data=' + hex(this.buf, this.len));
    }
  });
}

const seenIoctl = {};
Interceptor.attach(G('DeviceIoControl'), {
  onEnter(args) {
    const h = args[0].toString();
    this.h = h; this.code = args[1].toInt32() >>> 0;
    this.inBuf = args[2]; this.inLen = args[3].toInt32(); this.outBuf = args[4]; this.outLen = args[5].toInt32();
    this.mapped = (h in handles);
    if (!this.mapped) {
      const k = h + ':' + this.code.toString(16);
      if (seenIoctl[k]) { this.skip = true; return; }
      seenIoctl[k] = 1;
    }
    this.pre = hex(this.inBuf, this.inLen);
    this.b = (btCount++ < 60) ? bt(this.context) : '';
  },
  onLeave(ret) {
    if (this.skip) return;
    log('DeviceIoControl', 'h=' + this.h + (this.mapped ? '(' + handles[this.h].slice(0, 70) + ')' : '(unmapped)') + ' code=0x' + this.code.toString(16) + ' in=' + this.inLen + ' out=' + this.outLen + ' ret=' + ret + ' inData=' + this.pre + ' outData=' + hex(this.outBuf, this.outLen) + ' bt=' + this.b);
  }
});

Interceptor.attach(G('CloseHandle'), {
  onEnter(args) { delete handles[args[0].toString()]; }
});

log('init', 'io hooks installed');
