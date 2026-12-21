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

function hookHid(mod) {
  if (hookHid.done) return;
  hookHid.done = true;
  const sig = (n) => { try { return mod.findExportByName(n) || G(n); } catch (e) { return G(n); } };
  log('info', 'hooking HID hooks on ' + mod.name);
  const setF = sig('HidD_SetFeature');
  if (setF) Interceptor.attach(setF, {
    onEnter(args) {
      this.h = args[0].toString(); this.buf = args[1]; this.len = args[2].toInt32();
      this.data = hex(this.buf, this.len);
      this.b = (btCount++ < 60) ? bt(this.context) : '';
    },
    onLeave(ret) { log('SetFeature', 'h=' + this.h + '(' + (handles[this.h] || '?').slice(0, 60) + ') ret=' + ret + ' len=' + this.len + ' data=' + this.data + ' bt=' + this.b); }
  });
  const getF = sig('HidD_GetFeature');
  if (getF) Interceptor.attach(getF, {
    onEnter(args) { this.h = args[0].toString(); this.buf = args[1]; this.len = args[2].toInt32(); this.b = (btCount++ < 60) ? bt(this.context) : ''; },
    onLeave(ret) { log('GetFeature', 'h=' + this.h + '(' + (handles[this.h] || '?').slice(0, 60) + ') ret=' + ret + ' len=' + this.len + ' data=' + hex(this.buf, this.len) + ' bt=' + this.b); }
  });
  const getA = sig('HidD_GetAttributes');
  if (getA) Interceptor.attach(getA, {
    onEnter(args) { this.h = args[0].toString(); this.attrs = args[1]; },
    onLeave(ret) {
      try { log('GetAttributes', 'h=' + this.h + ' ret=' + ret + ' vid=' + this.attrs.add(4).readU16().toString(16) + ' pid=' + this.attrs.add(6).readU16().toString(16)); }
      catch (e) { log('GetAttributes', 'err ' + e); }
    }
  });
  for (const fn of ['HidD_GetInputReport', 'HidD_SetOutputReport']) {
    const p = sig(fn);
    if (!p) continue;
    Interceptor.attach(p, {
      onEnter(args) { this.h = args[0].toString(); this.buf = args[1]; this.len = args[2].toInt32(); this.fn = fn; this.pre = fn === 'HidD_SetOutputReport' ? hex(this.buf, this.len) : ''; },
      onLeave(ret) { log(this.fn, 'h=' + this.h + ' ret=' + ret + ' len=' + this.len + ' data=' + (this.fn === 'HidD_GetInputReport' ? hex(this.buf, this.len) : this.pre)); }
    });
  }
  for (const fn of ['HidD_GetPreparsedData']) {
    const p = sig(fn);
    if (p) Interceptor.attach(p, { onEnter(args) { this.h = args[0].toString(); }, onLeave(ret) { log(fn, 'h=' + this.h + ' ret=' + ret + ' ' + (handles[this.h] || '?').slice(0, 80)); } });
  }
}

const hidMod = Process.findModuleByName('HID.DLL') || Process.findModuleByName('hid.dll');
if (hidMod) hookHid(hidMod);
else if (typeof Process.attachModuleObserver === 'function') {
  Process.attachModuleObserver({
    onLoaded(m) { if (/^hid\.dll$/i.test(m.name)) hookHid(m); }
  });
  log('info', 'module observer attached');
} else {
  log('info', 'no module observer; will hook HID lazily');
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

try {
  Process.setExceptionHandler(function (d) {
    try {
      const mods = Process.enumerateModules();
      let where = d.address.toString();
      for (const m of mods) { if (d.address.compare(m.base) >= 0 && d.address.compare(m.base.add(m.size)) < 0) { where = m.name + '+0x' + d.address.sub(m.base).toString(16); break; } }
      if (d.type === 'access-violation' || d.type === 'illegal-instruction') log('EXCEPTION', d.type + ' at ' + where + ' pc=' + d.context.pc.sub(Process.getModuleByName('KeyboardDrv.exe').base).toString(16) + ' bt=' + Thread.backtrace(d.context, Backtracer.ACCURATE).slice(0, 8).map(a => { for (const m of mods) { if (a.compare(m.base) >= 0 && a.compare(m.base.add(m.size)) < 0) return m.name + '+0x' + a.sub(m.base).toString(16); } return a.toString(); }).join(' | '));
    } catch (e) { log('EXCEPTION', 'handler err ' + e); }
    return false;
  });
} catch (e) { log('info', 'no exception handler: ' + e); }
log('init', 'hooks installed observer=' + (typeof Process.attachModuleObserver));
