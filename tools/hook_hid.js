'use strict';
// Hook HID API calls in KeyboardDrv.exe and log buffers (attached at runtime).
const hex = (p, n) => {
  try { return Array.from(new Uint8Array(p.readByteArray(Math.min(n, 1060)))).map(b => b.toString(16).padStart(2, '0')).join(' '); }
  catch (e) { return '<read error ' + e + '>'; }
};
let seq = 0;
const t0 = Date.now();
function log(tag, msg) { send({ tag: tag, seq: seq++, t: Date.now() - t0, msg: msg }); }

let hid = Process.getModuleByName('HID.DLL');

const setF = hid.getExportByName('HidD_SetFeature');
Interceptor.attach(setF, {
  onEnter(args) { this.buf = args[1]; this.len = args[2].toInt32(); this.data = hex(this.buf, this.len); },
  onLeave(ret) { log('SetFeature', 'ret=' + ret + ' len=' + this.len + ' data=' + this.data); }
});
const getF = hid.getExportByName('HidD_GetFeature');
Interceptor.attach(getF, {
  onEnter(args) { this.buf = args[1]; this.len = args[2].toInt32(); },
  onLeave(ret) { log('GetFeature', 'ret=' + ret + ' len=' + this.len + ' data=' + hex(this.buf, this.len)); }
});
const getAttr = hid.getExportByName('HidD_GetAttributes');
Interceptor.attach(getAttr, {
  onEnter(args) { this.attrs = args[1]; },
  onLeave(ret) {
    try {
      const vid = this.attrs.add(4).readU16(), pid = this.attrs.add(6).readU16(), ver = this.attrs.add(8).readU16();
      log('GetAttributes', 'ret=' + ret + ' vid=' + vid.toString(16) + ' pid=' + pid.toString(16) + ' ver=' + ver.toString(16));
    } catch (e) { log('GetAttributes', 'err ' + e); }
  }
});

const hidHandles = new Set();
function hookCreate(fn) {
  const p = Module.getGlobalExportByName(fn);
  Interceptor.attach(p, {
    onEnter(args) {
      let name = '';
      try { name = args[0].isNull() ? '' : (fn.endsWith('W') ? args[0].readUtf16String() : args[0].readCString()); } catch (e) {}
      this.isHid = /hid#vid_258a/i.test(name);
      this.name = name;
    },
    onLeave(ret) {
      if (this.isHid) {
        if (ret.toInt32() !== -1) hidHandles.add(ret.toString());
        log(fn, 'open ret=' + ret + ' ' + this.name.slice(0, 90));
      }
    }
  });
}
hookCreate('CreateFileW'); hookCreate('CreateFileA');

for (const fn of ['WriteFile', 'ReadFile']) {
  const p = Module.getGlobalExportByName(fn);
  Interceptor.attach(p, {
    onEnter(args) {
      if (!hidHandles.has(args[0].toString())) return;
      const n = args[2].toInt32();
      if (n > 1100 || n <= 0) return;
      this.hit = true; this.buf = args[1]; this.len = n; this.ov = args[3];
    },
    onLeave(ret) {
      if (!this.hit) return;
      if (fn === 'WriteFile') log('WriteFile', 'ret=' + ret + ' len=' + this.len + ' data=' + hex(this.buf, this.len));
      else log('ReadFile', 'ret=' + ret + ' len=' + this.len + ' data=' + hex(this.buf, this.len));
    }
  });
}
const closeH = Module.getGlobalExportByName('CloseHandle');
Interceptor.attach(closeH, {
  onEnter(args) { hidHandles.delete(args[0].toString()); }
});
log('init', 'hooks installed');
