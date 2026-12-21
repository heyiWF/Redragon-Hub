'use strict';
/* Redragon KS104 WebHID configurator. Protocol reverse-engineered from KeyboardDrv.exe (V1.0.6.8). */

(function () {
  const D = window.KS104_DATA;
  const VID = 0x258a, PID = 0x0049;
  // The keyboard's optional 2.4G dongle (Compx/Areson "2.4G Wireless Receiver"). It only exposes a
  // 7-byte vendor feature report (0x06) + 7-byte input report (0x02); the 1032-byte configuration
  // block protocol does NOT exist on it, so it can be detected but not configured.
  const RECEIVER_VID = 0x25a7, RECEIVER_PID = 0xfa70;
  const RECEIVER_MSG = '检测到 2.4G 接收器（25A7:FA70）：它只提供键盘输入通道，没有配置读写通道（官方驱动在 2.4G 下同样无法配置）。请插上 USB 线后再连接并下发配置；配置保存在键盘上，2.4G 模式下同样生效。';

  // ---------------------------------------------------------------------------
  // HID usage tables (for key labels and the assignment dropdown)
  // ---------------------------------------------------------------------------
  const KEY_NAMES = {};
  (function () {
    const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    for (let i = 0; i < 26; i++) KEY_NAMES[0x04 + i] = alpha[i];
    const digits = '1234567890';
    for (let i = 0; i < 10; i++) KEY_NAMES[0x1e + i] = digits[i];
    Object.assign(KEY_NAMES, {
      0x28: 'Enter', 0x29: 'Esc', 0x2a: 'Backspace', 0x2b: 'Tab', 0x2c: 'Space',
      0x2d: '-', 0x2e: '=', 0x2f: '[', 0x30: ']', 0x31: '\\', 0x33: ';', 0x34: "'",
      0x35: '`', 0x36: ',', 0x37: '.', 0x38: '/', 0x39: 'CapsLock',
      0x46: 'PrtSc', 0x47: 'ScrollLock', 0x48: 'Pause', 0x49: 'Insert', 0x4a: 'Home',
      0x4b: 'PgUp', 0x4c: 'Delete', 0x4d: 'End', 0x4e: 'PgDn',
      0x4f: 'Right', 0x50: 'Left', 0x51: 'Down', 0x52: 'Up',
      0x53: 'NumLock', 0x54: 'Num /', 0x55: 'Num *', 0x56: 'Num -', 0x57: 'Num +',
      0x58: 'Num Enter', 0x59: 'Num 1', 0x5a: 'Num 2', 0x5b: 'Num 3', 0x5c: 'Num 4',
      0x5d: 'Num 5', 0x5e: 'Num 6', 0x5f: 'Num 7', 0x60: 'Num 8', 0x61: 'Num 9',
      0x62: 'Num 0', 0x63: 'Num .', 0x64: 'Non-US \\', 0x65: 'Menu', 0x66: 'Power',
      0x67: 'Num =',
      0xe0: 'Left Ctrl', 0xe1: 'Left Shift', 0xe2: 'Left Alt', 0xe3: 'Left Win',
      0xe4: 'Right Ctrl', 0xe5: 'Right Shift', 0xe6: 'Right Alt', 0xe7: 'Right Win',
    });
    for (let i = 0; i < 12; i++) KEY_NAMES[0x3a + i] = 'F' + (i + 1);
    for (let i = 0; i < 12; i++) KEY_NAMES[0x68 + i] = 'F' + (i + 13);
  })();

  // Consumer page (0x0C) usages that fit in one byte (the d4 record stores usage as 1 byte)
  const CONSUMER_NAMES = {
    0x21: '搜索', 0x22: '主页', 0x23: '返回', 0x6f: '亮度+', 0x70: '亮度-',
    0xb3: '快进', 0xb4: '快退', 0xb5: '下一曲', 0xb6: '上一曲', 0xb7: '停止',
    0xb8: '弹出', 0xcd: '播放/暂停', 0xe2: '静音', 0xe9: '音量+', 0xea: '音量-',
  };

  const isModifierUsage = (u) => u >= 0xe0 && u <= 0xe7;
  const isConsumerUsage = (u) => Object.prototype.hasOwnProperty.call(CONSUMER_NAMES, u);

  // ---------------------------------------------------------------------------
  // Protocol constants
  // ---------------------------------------------------------------------------
  const B6_MODE_OFF = 0x15;
  const b6GroupOff = (mode) => 0x26 + 2 * (mode - 1); // modes 1..20
  const B8_ROW_OFF = (mode) => 0x1d + 21 * (mode - 1);
  const B8_GROUPS = 7;                                // 7 colour groups (RGB triplets) per mode
  const recOff = (rec) => 8 + rec * 4;

  const MACRO_BLOCKS = [0xdc, 0xe0, 0xe4, 0xe8];      // 4 × 1024 B = 32 macro slots × 128 B
  const MACRO_SLOT_SIZE = 128;
  const MACRO_SLOTS = 32;
  const MACRO_CMD_WRITE = 0x05, MACRO_CMD_READ = 0x85, MACRO_FLAG = 0x40;
  const MACRO_DELAY_USAGE = 0xf0;                     // pseudo usage the driver uses for "延时"

  const PERKEY_REPORT = 0x08, PERKEY_LEDS = 126;      // feature report 0x08: 08 0a 7a 01 + 126×RGB

  const b64dec = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const CUSTOM_BC = D.customBc ? b64dec(D.customBc) : null; // helper blocks the driver writes for mode 21
  const CUSTOM_C0 = D.customC0 ? b64dec(D.customC0) : null;

  // ---------------------------------------------------------------------------
  // Data helpers
  // ---------------------------------------------------------------------------
  const KEY_TO_REC = {};
  Object.keys(D.rec2key).forEach((rec) => { KEY_TO_REC[D.rec2key[rec]] = parseInt(rec, 10); });

  const KEY_BY_N = {};
  D.keys.forEach((k) => { KEY_BY_N[k.n] = k; });

  const DEFAULT_D4 = Uint8Array.from(atob(D.defaultD4), (c) => c.charCodeAt(0));
  const MODE_BY_ID = {};
  const MODE_BY_HW = {};
  D.modes.forEach((m) => { MODE_BY_ID[m.id] = m; MODE_BY_HW[m.hw] = m; });

  // ---------------------------------------------------------------------------
  // Device layer (WebHID)
  // ---------------------------------------------------------------------------
  const dev = {
    cmd: null,    // collection exposing feature report 0x05 (command channel)
    data: null,   // collection exposing feature report 0x06 (1031-byte data blocks)
    perkey: null, // collection exposing feature report 0x08 (per-key colours, 382 bytes)
    connected: false,
  };

  function hasFeatureReport(d, id) {
    return (d.collections || []).some((c) => (c.featureReports || []).some((r) => r.reportId === id));
  }

  function isReceiverDevice(d) {
    return d.vendorId === RECEIVER_VID && d.productId === RECEIVER_PID;
  }

  async function hidSend(device, reportId, payload) {
    await device.sendFeatureReport(reportId, new Uint8Array(payload));
  }

  async function hidRecv(device, reportId) {
    const dv = await device.receiveFeatureReport(reportId);
    const u8 = new Uint8Array(dv.buffer, dv.byteOffset, dv.byteLength);
    if (u8.length && u8[0] === reportId) return u8.slice();
    // Some implementations strip the report ID: prepend it so callers always see [id, ...data]
    const out = new Uint8Array(u8.length + 1);
    out[0] = reportId; out.set(u8, 1);
    return out;
  }

  async function cmd5(payload5) {
    await hidSend(dev.cmd, 0x05, payload5);
  }

  async function readBlock(blkCmd, blk) {
    await cmd5([blkCmd, blk, 0, 0, 0]);
    await sleep(30);
    return await hidRecv(dev.data, 0x06);
  }

  const readB6 = () => readBlock(0x83, 0xb6);
  const readB8 = () => readBlock(0x88, 0xb8);
  const readD4 = () => readBlock(0x84, 0xd4);

  async function writeBlock(block1032, cmdByte, flag) {
    const buf = new Uint8Array(1032);
    buf.set(block1032.subarray(0, 1032));
    buf[0] = 0x06; buf[1] = cmdByte; buf[2] = block1032[2]; buf[3] = 0; buf[4] = flag;
    await hidSend(dev.data, 0x06, buf.subarray(1)); // 1031-byte payload (report ID is prepended by the browser)
  }
  const writeB6 = (b) => writeBlock(b, 0x03, 0x00);
  const writeB8 = (b) => writeBlock(b, 0x08, 0x40);
  const writeD4 = (b) => writeBlock(b, 0x04, 0x40);

  // Raw block write: [06 cmd blk 00 flag 00 00 00 data(1024)]
  async function writeRawBlock(blk, cmdByte, flag, data1024) {
    const buf = new Uint8Array(1032);
    buf[0] = 0x06; buf[1] = cmdByte; buf[2] = blk; buf[3] = 0; buf[4] = flag;
    buf.set(data1024.subarray(0, 1024), 8);
    await hidSend(dev.data, 0x06, buf.subarray(1));
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  async function queryDevice() {
    await cmd5([0x81, 0, 0, 0, 0]);
    const r = await hidRecv(dev.cmd, 0x05);
    return r;
  }

  // ---------------------------------------------------------------------------
  // Device info (WebHID only exposes product name, VID/PID and collection/report layout)
  // ---------------------------------------------------------------------------
  const REPORT_LABELS = {
    'Feature:5': '命令通道 0x05',
    'Feature:6': '数据块通道 0x06',
    'Feature:8': '逐键颜色 0x08',
    'Input:3': '状态输入 0x03',
  };
  // Fallbacks for environments whose HIDReportInfo has no usable items[] (the real report sizes
  // are read from the descriptors at runtime when available).
  const REPORT_BYTES_FALLBACK = { 'Feature:5': 6, 'Feature:6': 1032, 'Feature:8': 382, 'Input:3': 4 };

  function reportBytes(report, key) {
    let bits = 0, known = false;
    const items = report && Array.isArray(report.items) ? report.items : [];
    for (const it of items) {
      const size = it.reportSize | 0, count = it.reportCount | 0;
      if (size > 0 && count > 0) { bits += size * count; known = true; }
    }
    const id = report && report.reportId ? 1 : 0;
    if (known) return Math.ceil(bits / 8) + id;
    return REPORT_BYTES_FALLBACK[key] || null;
  }

  function collectChannels(devices) {
    const seen = {};
    const out = [];
    const add = (kind, report) => {
      const id = report && report.reportId ? (report.reportId & 0xff) : 0;
      const key = kind + ':' + id;
      if (seen[key]) return;
      seen[key] = true;
      const label = REPORT_LABELS[key] || (kind + ' 0x' + id.toString(16).padStart(2, '0'));
      out.push({ key, kind, reportId: id, label, bytes: reportBytes(report, key) });
    };
    for (const d of devices) {
      for (const c of (d.collections || [])) {
        for (const r of (c.inputReports || [])) add('Input', r);
        for (const r of (c.outputReports || [])) add('Output', r);
        for (const r of (c.featureReports || [])) add('Feature', r);
      }
    }
    return out;
  }

  function devicesList() {
    // We only keep the devices we were granted; WebHID exposes all top-level collections this way.
    if (typeof navigator === 'undefined' || !navigator.hid || !navigator.hid.getDevices) return Promise.resolve([]);
    return navigator.hid.getDevices().catch(() => []);
  }

  async function connect() {
    if (!navigator.hid) throw new Error('当前浏览器不支持 WebHID');
    // Ask for permission. Users may select one or more "Gaming Keyboard" entries (or the 2.4G receiver,
    // which we list so it can be recognised and explained instead of silently failing).
    try {
      await navigator.hid.requestDevice({
        filters: [
          { vendorId: VID, productId: PID },
          { vendorId: RECEIVER_VID, productId: RECEIVER_PID },
        ],
      });
    } catch (e) {
      // user cancelled -> still try previously granted devices
      if (e && e.name === 'NotFoundError') throw new Error('未选择设备');
    }
    const all = await navigator.hid.getDevices();
    const ours = all.filter((d) => d.vendorId === VID && d.productId === PID);
    const receivers = all.filter(isReceiverDevice);
    dev.cmd = null; dev.data = null; dev.perkey = null; dev.connected = false;
    for (const d of ours) {
      if (!d.opened) { try { await d.open(); } catch (e) { /* ignore */ } }
      if (hasFeatureReport(d, 0x05)) dev.cmd = d;
      if (hasFeatureReport(d, 0x06)) dev.data = d;
      if (hasFeatureReport(d, 0x08)) dev.perkey = d;
    }
    if (!dev.cmd || !dev.data) {
      if (receivers.length) throw new Error(RECEIVER_MSG);
      throw new Error('需要同时授权两个接口（报告 0x05 与 0x06）。请再点一次「连接键盘」，在弹窗中选择其它 "Gaming Keyboard" 条目（可按住 Ctrl 多选全部）。');
    }
    dev.connected = true;
    state.deviceInfo = {
      name: dev.cmd.productName || dev.data.productName || 'Gaming Keyboard',
      vid: VID, pid: PID,
    };
    state.channels = collectChannels(ours);
    state.deviceStatus = null;
    state.queryMs = null;
  }

  // ---------------------------------------------------------------------------
  // Local storage helpers
  // ---------------------------------------------------------------------------
  const LS_KEY = 'ks104.web.profiles.v1';
  const LS_MACRO = 'ks104.web.macros.v1';
  const LS_PERKEY = 'ks104.web.perkey.v1';

  function b64enc(u8) { let s = ''; for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s); }

  function cloneBlocks(src) {
    return { b6: src.b6.slice(), b8: src.b8.slice(), d4: src.d4.slice() };
  }

  function loadMacros() {
    const empty = () => Array.from({ length: MACRO_SLOTS }, () => ({ name: '', actions: [] }));
    try {
      const o = JSON.parse(localStorage.getItem(LS_MACRO));
      if (!Array.isArray(o) || o.length !== MACRO_SLOTS) return empty();
      return o.map((m) => (m && Array.isArray(m.actions)
        ? { name: String(m.name || '').slice(0, 24), actions: m.actions.filter((a) => a && (a.type === 'down' || a.type === 'up' || a.type === 'delay')).map((a) => ({ type: a.type, usage: (a.usage | 0) & 255, delay: Math.max(0, Math.min(60000, a.delay | 0)) })) }
        : { name: '', actions: [] }));
    } catch (e) { return empty(); }
  }
  function saveMacros() {
    try { localStorage.setItem(LS_MACRO, JSON.stringify(state.macros)); } catch (e) { /* ignore */ }
  }
  function loadPerkey() {
    try {
      const s = localStorage.getItem(LS_PERKEY);
      if (s) { const u = b64dec(s); if (u.length === PERKEY_LEDS * 3) return u; }
    } catch (e) { /* ignore */ }
    return new Uint8Array(PERKEY_LEDS * 3);
  }
  function savePerkey() {
    try { localStorage.setItem(LS_PERKEY, b64enc(state.perkey)); } catch (e) { /* ignore */ }
  }

  // ---------------------------------------------------------------------------
  // Working state
  // ---------------------------------------------------------------------------
  const state = {
    b6: null, b8: null, d4: null,   // raw 1032-byte blocks
    dirty: false,
    profile: 0,
    autoApply: true,
    selectedKey: null,
    colorGroup: 0,                  // 0..6 selected colour group (b8 row)
    preview: true,
    perkeyEdit: false,
    perkeyColor: [255, 0, 0],
    perkey: loadPerkey(),           // 126 × RGB (indexed by key LED index `d`)
    macros: loadMacros(),
    macroSel: 0,
    lastKeyClick: null,
    previewFrames: 0,
    deviceInfo: null,               // { name, vid, pid }
    channels: [],                   // granted HID report channels (from device.collections)
    deviceStatus: null,             // 0x81 status query response (array of bytes, incl. report id)
    queryMs: null,                  // round-trip time of the status query
  };

  function usageName(rec) {
    const type = rec[0], u = rec[3];
    if (type === 0x20) return 'Fn（不可编程）';
    if (type === 0x05) {
      const m = state.macros && state.macros[u];
      return '宏 ' + (u + 1) + (m && m.name ? '（' + m.name + '）' : '');
    }
    if (u === 0) return '无功能';
    if (type === 0x04 || isConsumerUsage(u)) return CONSUMER_NAMES[u] || ('媒体 0x' + u.toString(16) + '（媒体）');
    return KEY_NAMES[u] || ('Usage 0x' + u.toString(16).padStart(2, '0'));
  }

  // ---------------------------- LED getters/setters -------------------------
  // b6[0x15] stores the hardware mode value (`hw`): 1..20 effects, 21 custom, 0 off (id 22).
  function getMode() {
    if (!state.b6) return 1;
    const m = MODE_BY_HW[state.b6[B6_MODE_OFF]];
    return m ? m.id : 1;
  }

  function getGroup(mode) {
    if (!state.b6 || mode < 1 || mode > 20) return null;
    const off = b6GroupOff(mode);
    return [state.b6[off], state.b6[off + 1]];
  }

  function getColorGroups(mode) {
    const out = [];
    if (!state.b8) return out;
    const row = B8_ROW_OFF(mode);
    for (let i = 0; i < B8_GROUPS; i++) out.push([state.b8[row + i * 3], state.b8[row + i * 3 + 1], state.b8[row + i * 3 + 2]]);
    return out;
  }

  function getLedSettings() {
    const mode = getMode();
    const g = getGroup(mode);
    const colors = state.b8 ? getColorGroups(mode) : [[255, 0, 0]];
    const cg = Math.max(0, Math.min(B8_GROUPS - 1, state.colorGroup));
    return {
      mode,
      brightness: g ? (g[1] & 0x0f) : 1,
      speed: g ? ((g[1] >> 4) & 0x0f) : 1,
      mix: g ? (g[0] === 0x07) : false,
      color: colors[cg] || [255, 0, 0],
      colors,
      colorGroup: cg,
    };
  }

  function setMode(id) {
    const m = MODE_BY_ID[id];
    state.b6[B6_MODE_OFF] = m ? m.hw : id;
    state.colorGroup = 0;
    markDirty();
  }

  function setGroupField(field, value) {
    const mode = getMode();
    const off = b6GroupOff(mode);
    if (mode < 1 || mode > 20) return;
    if (field === 'mix') state.b6[off] = value ? 0x07 : 0x00;
    else {
      let g = state.b6[off + 1];
      if (field === 'brightness') g = (g & 0xf0) | (value & 0x0f);
      if (field === 'speed') g = (g & 0x0f) | ((value & 0x0f) << 4);
      state.b6[off + 1] = g;
    }
    markDirty();
  }

  // Writes the colour into the selected colour group of the current mode's b8 row.
  function setColor(r, g, b) {
    const mode = getMode();
    const cg = Math.max(0, Math.min(B8_GROUPS - 1, state.colorGroup));
    const row = B8_ROW_OFF(mode) + 3 * cg;
    state.b8[row] = r & 255; state.b8[row + 1] = g & 255; state.b8[row + 2] = b & 255;
    markDirty();
  }

  // ------------------------------ per-key colours ----------------------------
  function perkeyGet(k) {
    const i = (k.d | 0) * 3;
    return [state.perkey[i], state.perkey[i + 1], state.perkey[i + 2]];
  }
  function perkeySet(k, rgb) {
    const i = (k.d | 0) * 3;
    state.perkey[i] = rgb[0] & 255; state.perkey[i + 1] = rgb[1] & 255; state.perkey[i + 2] = rgb[2] & 255;
  }

  // ------------------------------ macros -------------------------------------
  function encodeMacro(actions) {
    const out = new Uint8Array(MACRO_SLOT_SIZE);
    out[0] = 0x00; out[1] = 0x01;               // header written by the driver when the macro has no header
    let p = 2;
    for (const a of actions) {
      let usage, flag = 0;
      if (a.type === 'delay') { usage = MACRO_DELAY_USAGE; flag = 0x80; }
      else if (a.type === 'up') { usage = a.usage & 0xff; flag = 0x80; }
      else { usage = a.usage & 0xff; }
      const delay = Math.max(0, Math.min(0xffffffff, a.delay | 0));
      if (delay <= 0x7f) {
        if (p + 2 > MACRO_SLOT_SIZE) break;
        out[p] = flag | Math.max(3, Math.min(0x7f, delay));
        out[p + 1] = usage; p += 2;
      } else {
        if (p + 6 > MACRO_SLOT_SIZE) break;
        const tens = Math.max(3, Math.min(0x7f, delay % 100));
        const q = Math.min(0xffff, Math.floor(delay / 100));
        out[p] = flag | tens; out[p + 1] = usage; out[p + 2] = 0; out[p + 3] = 3;
        out[p + 4] = (q >> 8) & 0xff; out[p + 5] = q & 0xff; p += 6;
      }
    }
    return out;
  }

  function decodeMacro(buf) {
    const acts = [];
    let p = 2;
    while (p + 2 <= buf.length) {
      const b = buf[p], usage = buf[p + 1];
      if (b === 0 && usage === 0) break;
      let delay = b & 0x7f, adv = 2;
      // 6-byte form: [flag|delay%100, usage, 0x00, 0x03, hi, lo]  (a 2-byte entry is always followed by a
      // byte >= 0x03, so the 0x00,0x03 marker is unambiguous)
      if (p + 6 <= buf.length && buf[p + 2] === 0x00 && buf[p + 3] === 0x03) {
        delay = ((buf[p + 4] << 8) | buf[p + 5]) * 100 + delay;
        adv = 6;
      }
      if (usage === MACRO_DELAY_USAGE) acts.push({ type: 'delay', usage: 0, delay });
      else acts.push({ type: (b & 0x80) ? 'up' : 'down', usage, delay });
      p += adv;
    }
    return acts;
  }

  function buildMacroBlocks() {
    return MACRO_BLOCKS.map((blk, bi) => {
      const data = new Uint8Array(1024);
      for (let j = 0; j < 8; j++) data.set(encodeMacro(state.macros[bi * 8 + j].actions), j * MACRO_SLOT_SIZE);
      return { blk, data };
    });
  }

  async function writeMacros() {
    if (!dev.connected) throw new Error('未连接');
    for (const { blk, data } of buildMacroBlocks()) {
      await writeRawBlock(blk, MACRO_CMD_WRITE, MACRO_FLAG, data);
      await sleep(45);
    }
  }

  async function readMacrosFromDevice() {
    if (!dev.connected) throw new Error('未连接');
    for (let bi = 0; bi < MACRO_BLOCKS.length; bi++) {
      const resp = await readBlock(MACRO_CMD_READ, MACRO_BLOCKS[bi]);
      const data = resp.subarray(8, 1032);
      for (let j = 0; j < 8; j++) {
        const acts = decodeMacro(data.subarray(j * MACRO_SLOT_SIZE, (j + 1) * MACRO_SLOT_SIZE));
        state.macros[bi * 8 + j].actions = acts;
      }
    }
    saveMacros();
    renderMacro();
  }

  // ------------------------------ keymap getters -----------------------------
  function getKeyRec(keyN) {
    const rec = KEY_TO_REC[keyN];
    if (rec === undefined || !state.d4) return null;
    const off = recOff(rec);
    return { rec, off, type: state.d4[off], b1: state.d4[off + 1], b2: state.d4[off + 2], usage: state.d4[off + 3] };
  }

  function getDefaultKeyRec(keyN) {
    const rec = KEY_TO_REC[keyN];
    const off = recOff(rec);
    return { rec, off, type: DEFAULT_D4[off], b1: DEFAULT_D4[off + 1], b2: DEFAULT_D4[off + 2], usage: DEFAULT_D4[off + 3] };
  }

  function isKeyModified(keyN) {
    if (!state.d4) return false;
    const cur = getKeyRec(keyN), def = getDefaultKeyRec(keyN);
    if (!cur) return false;
    return cur.type !== def.type || cur.usage !== def.usage || cur.b2 !== def.b2;
  }

  function assignKey(keyN, usage, kind) {
    const rec = KEY_TO_REC[keyN];
    const off = recOff(rec);
    // kind: 'default' | 'function'
    if (kind === 'default') {
      state.d4.set(DEFAULT_D4.subarray(off, off + 4), off);
    } else {
      const defType = DEFAULT_D4[off];
      let type = 0x00;
      if (isConsumerUsage(usage)) type = 0x04;
      else if (isModifierUsage(usage)) type = defType === 0x06 ? 0x06 : 0x00;
      else type = 0x00;
      state.d4[off] = type; state.d4[off + 1] = 0; state.d4[off + 2] = 0; state.d4[off + 3] = usage & 255;
    }
    markDirty();
  }

  // Assign a macro slot (0-based) to a key: d4 record 05 00 00 (slot).
  function assignMacro(keyN, slot) {
    const rec = KEY_TO_REC[keyN];
    const off = recOff(rec);
    state.d4[off] = 0x05; state.d4[off + 1] = 0; state.d4[off + 2] = 0; state.d4[off + 3] = slot & 0xff;
    markDirty();
  }

  // ---------------------------------------------------------------------------
  // Dirty / apply
  // ---------------------------------------------------------------------------
  function markDirty() {
    state.dirty = true;
    updateDirtyTag();
  }

  function clearDirty() {
    state.dirty = false;
    updateDirtyTag();
  }

  function updateDirtyTag() {
    el('dirty-tag').classList.toggle('hidden', !state.dirty);
  }

  let ledDebounce = null;
  function scheduleLedApply() {
    if (!dev.connected || !state.autoApply) return;
    clearTimeout(ledDebounce);
    ledDebounce = setTimeout(async () => {
      try {
        await applyLed();
        setNote('已自动应用到键盘');
      } catch (e) {
        setNote('自动应用失败：' + e.message);
      }
    }, 120);
  }

  // Driver-observed auto apply for LED controls: read b6 -> write b8 -> write b6 (no d4)
  async function applyLed() {
    if (!dev.connected) throw new Error('未连接');
    await readB6();
    await sleep(30);
    await writeB8(state.b8);
    await sleep(45);
    await writeB6(state.b6);
  }

  // Driver-observed full apply: read b6 -> write b8 -> read d4 -> write d4 -> write b6
  async function applyFull() {
    if (!dev.connected) throw new Error('未连接');
    await readB6();
    await sleep(30);
    await writeB8(state.b8);
    await sleep(30);
    await readD4();
    await sleep(30);
    await writeD4(state.d4);
    await sleep(45);
    await writeB6(state.b6);
  }

  async function readAllFromDevice() {
    const b6 = await readB6();
    const b8 = await readB8();
    const d4 = await readD4();
    state.b6 = b6; state.b8 = b8; state.d4 = d4;
    // Status query (0x81) — also gives a round-trip time for the command channel.
    const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
    try {
      const t0 = now();
      const st = await queryDevice();
      state.queryMs = now() - t0;
      state.deviceStatus = st ? Array.from(st) : null;
    } catch (e) { state.deviceStatus = null; state.queryMs = null; }
    clearDirty();
    renderAll();
    try { await readMacrosFromDevice(); } catch (e) { /* optional */ }
  }

  // ---------------------------------------------------------------------------
  // Profiles (localStorage)
  // ---------------------------------------------------------------------------
  function loadProfiles() {
    try {
      const raw = localStorage.getItem(LS_KEY);
      if (!raw) return null;
      const p = JSON.parse(raw);
      if (!p || !Array.isArray(p.profiles) || p.profiles.length !== 3) return null;
      return p.profiles.map((pr) => pr ? { b6: b64dec(pr.b6), b8: b64dec(pr.b8), d4: b64dec(pr.d4) } : null);
    } catch (e) { return null; }
  }

  function saveProfiles(arr) {
    try {
      localStorage.setItem(LS_KEY, JSON.stringify({
        profiles: arr.map((pr) => pr ? { b6: b64enc(pr.b6), b8: b64enc(pr.b8), d4: b64enc(pr.d4) } : null),
      }));
    } catch (e) { /* storage may be unavailable */ }
  }

  let profiles = loadProfiles() || [null, null, null];

  function storeCurrentProfile() {
    if (state.b6 && state.b8 && state.d4) {
      profiles[state.profile] = cloneBlocks(state);
      saveProfiles(profiles);
    }
  }

  function switchProfile(idx) {
    storeCurrentProfile();
    state.profile = idx;
    const p = profiles[idx];
    if (p && p.b6 && p.b8 && p.d4) {
      state.b6 = p.b6.slice(); state.b8 = p.b8.slice(); state.d4 = p.d4.slice();
      clearDirty();
      renderAll();
      toast('已切换到 配置文件 ' + (idx + 1));
    } else {
      toast('配置文件 ' + (idx + 1) + ' 尚未保存数据，点击「从设备读取」或「应用」后保存');
      renderProfileButtons();
    }
  }

  // ---------------------------------------------------------------------------
  // DOM helpers
  // ---------------------------------------------------------------------------
  const el = (id) => document.getElementById(id);
  let toastTimer = null;
  function toast(msg) {
    const t = el('toast');
    t.textContent = msg;
    t.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add('hidden'), 2200);
  }
  function setNote(msg) { el('led-note').textContent = msg || ''; }
  function setMacroNote(msg) { const n = el('macro-note'); if (n) n.textContent = msg || ''; }
  function setPerkeyNote(msg) { const n = el('perkey-note'); if (n) n.textContent = msg || ''; }

  // ---------------------------------------------------------------------------
  // LED effect preview on the keyboard layout
  // ---------------------------------------------------------------------------
  function hsv(h, s, v) {
    h = ((h % 360) + 360) % 360;
    const c = v * s, x = c * (1 - Math.abs(((h / 60) % 2) - 1)), m = v - c;
    let r = 0, g = 0, b = 0;
    if (h < 60) { r = c; g = x; } else if (h < 120) { r = x; g = c; }
    else if (h < 180) { g = c; b = x; } else if (h < 240) { g = x; b = c; }
    else if (h < 300) { r = x; b = c; } else { r = c; b = x; }
    return [Math.round((r + m) * 255), Math.round((g + m) * 255), Math.round((b + m) * 255)];
  }
  const scaleRgb = (c, f) => [Math.min(255, Math.round(c[0] * f)), Math.min(255, Math.round(c[1] * f)), Math.min(255, Math.round(c[2] * f))];

  function previewContext(t) {
    const s = getLedSettings();
    const m = MODE_BY_ID[s.mode] || {};
    const bright = Math.max(1, Math.min(4, s.brightness | 0 || 1));
    const speed = Math.max(1, Math.min(4, s.speed | 0 || 1));
    return {
      mode: s.mode, colors: s.colors, mix: s.mix,
      br: 0.25 + 0.75 * (bright / 4),
      sp: 0.35 + 0.65 * (speed / 4),
      T: t * (0.35 + 0.65 * (speed / 4)),
      flags: m,
    };
  }

  function previewColor(k, t, ctx) {
    const mode = ctx.mode;
    if (mode === 22) return null;
    const cols = ctx.colors || [];
    const c0 = cols[0] || [255, 0, 0];
    const br = ctx.br;
    const cx = (k.x + k.x2) / 2, cy = (k.y + k.y2) / 2;
    const u = cx / 687, v = cy / 227;
    const T = ctx.T;
    const mixCol = (i) => (ctx.mix && cols.length ? cols[((i % cols.length) + cols.length) % cols.length] : c0);
    const dim = (c, f) => scaleRgb(c, f * br);
    const n = k.n;
    switch (mode) {
      case 1: return dim(c0, 1);
      case 2: return dim(c0, 0.15 + 0.85 * (0.5 + 0.5 * Math.sin(T * 2.4)));
      case 3: return scaleRgb(hsv(u * 360 + v * 80 + T * 60, 1, 1), br);
      case 4: {
        const period = 1.6, idx = Math.floor(T / period), ph = (T % period) / period;
        let seed = (idx * 9301 + 49297) % 233280; const rx = (seed / 233280) * 687;
        seed = (seed * 9301 + 49297) % 233280; const ry = (seed / 233280) * 227;
        const d = Math.hypot(cx - rx, cy - ry), rad = ph * 480;
        const f = Math.max(0, 1 - Math.abs(d - rad) / 34);
        return f > 0.02 ? dim(mixCol(n), f) : dim(c0, 0.05);
      }
      case 5: {
        const period = 1.4, idx = Math.floor(T / period), ph = (T % period) / period;
        const seed = (idx * 7919 + 104729) % 233280, rx = (seed / 233280) * 687;
        const ry = ph * 320 - 40;
        const d = Math.hypot((cx - rx) * 0.6, cy - ry);
        const f = Math.max(0, 1 - d / 40);
        return f > 0.02 ? dim(mixCol(n), f) : dim(c0, 0.04);
      }
      case 6: {
        const ang = Math.atan2(cy - 113, cx - 343) * 180 / Math.PI;
        return scaleRgb(hsv(ang + T * 90, 1, 1), br);
      }
      case 7: {
        const lc = state.lastKeyClick;
        let f = 0;
        if (lc) {
          const dt = (performance.now() - lc.t) / 1000;
          if (dt < 1.2) {
            const d = Math.hypot(cx - (lc.k.x + lc.k.x2) / 2, cy - (lc.k.y + lc.k.y2) / 2);
            const rad = (dt / 1.2) * 360;
            f = Math.max(0, 1 - Math.abs(d - rad) / 30) * (1 - dt / 1.2);
          }
        }
        return f > 0.02 ? dim(mixCol(n), f) : dim(c0, 0.05);
      }
      case 8: {
        const h = ((n * 2654435761) >>> 0) / 4294967295;
        const tw = Math.pow(Math.max(0, Math.sin(T * (1.5 + h * 2) + h * 20)), 6);
        return dim(mixCol(Math.floor(h * 7)), 0.08 + 0.92 * tw);
      }
      case 9: {
        const pos = ((T * 0.35) % 1.3) - 0.15;
        const f = Math.max(0, 1 - Math.abs(u - pos) / 0.12);
        return f > 0.02 ? dim(mixCol(n), f) : dim(c0, 0.04);
      }
      case 10: return scaleRgb(hsv(u * 360 - v * 120 - T * 120, 1, 0.85), br);
      case 11: {
        const w = 0.5 + 0.5 * Math.sin(u * 9 + v * 5 + T * 2.2);
        return dim(mixCol(Math.floor((u * 7 + T) % 7)), 0.15 + 0.85 * w);
      }
      case 12: {
        const pos = ((T * 0.4) % 1.4) - 0.2;
        const f = u <= pos ? Math.max(0, 1 - (pos - u) / 0.35) : 0;
        return f > 0.02 ? dim(mixCol(n), f) : dim(c0, 0.03);
      }
      case 13: return dim(c0, 0.1 + 0.9 * (0.5 + 0.5 * Math.sin(u * 14 - T * 3)));
      case 14: {
        const ph = (T * 0.5) % 2, pos = ph < 1 ? ph : 2 - ph;
        const f = Math.max(0, 1 - Math.abs(u - pos) / 0.08);
        return f > 0.02 ? dim(c0, f) : dim(c0, 0.04);
      }
      case 15: {
        const ang = Math.atan2(cy - 113, cx - 343);
        const seg = Math.floor(((ang + T * 1.5) / (Math.PI * 2)) * 8 + 16) % 2;
        return seg ? dim(c0, 0.9) : dim(c0, 0.12);
      }
      case 16: return scaleRgb(hsv(v * 360 + T * 140, 1, 1), br);
      case 17: {
        const d = Math.hypot(cx - 343, cy - 113) / 380;
        const w = 0.5 + 0.5 * Math.sin(d * 18 - T * 3);
        return scaleRgb(hsv(d * 300 + T * 40, 0.9, 0.35 + 0.65 * w), br);
      }
      case 18: {
        const ang = Math.atan2(cy - 113, cx - 343);
        const w = 0.5 + 0.5 * Math.sin(ang * 3 - T * 4 + Math.hypot(cx - 343, cy - 113) / 40);
        return dim(mixCol(Math.floor(((ang + Math.PI) / (2 * Math.PI)) * 7)), 0.1 + 0.9 * w);
      }
      case 19: {
        const ph = (T * 0.6) % 2, pos = ph < 1 ? ph : 2 - ph;
        const d = Math.hypot((u - pos) * 687, (v - 0.5) * 227 * 0.5);
        const f = Math.max(0, 1 - d / 70);
        return f > 0.02 ? dim(mixCol(n), f) : dim(c0, 0.03);
      }
      case 20: {
        const w = 0.5 + 0.5 * Math.sin(u * 10 + T * 2);
        return scaleRgb(hsv(u * 360 + T * 50, 1, 0.35 + 0.65 * w), br);
      }
      case 21: {
        const c = perkeyGet(k);
        if (c[0] || c[1] || c[2]) return c;
        return dim(c0, 0.05);
      }
    }
    return null;
  }

  // The preview is driven by a 66ms timer (≈15 fps) rather than requestAnimationFrame: it keeps
  // running in background tabs and in headless environments where rAF is throttled.
  let previewTimer = null;
  function previewTick() {
    if (!state.preview || !state.b6 || !state.b8) return;
    const now = (typeof performance !== 'undefined' ? performance.now() : Date.now()) / 1000;
    applyPreviewFrame(now);
  }

  function applyPreviewFrame(t) {
    const svg = el('keyboard');
    if (!svg) return;
    const ctx = previewContext(t);
    state.previewFrames++;
    const groups = svg.querySelectorAll('g[data-key]');
    for (let i = 0; i < groups.length; i++) {
      const g = groups[i];
      const k = KEY_BY_N[parseInt(g.dataset.key, 10)];
      const rect = g.querySelector('rect');
      if (!k || !rect) continue;
      const c = previewColor(k, t, ctx);
      rect.style.fill = c ? 'rgb(' + c[0] + ',' + c[1] + ',' + c[2] + ')' : '';
    }
  }

  function clearPreviewFills() {
    const svg = el('keyboard');
    if (!svg) return;
    svg.querySelectorAll('rect.key').forEach((r) => { r.style.fill = ''; });
  }

  function startPreview() {
    if (previewTimer == null && typeof setInterval === 'function') previewTimer = setInterval(previewTick, 66);
  }

  // ---------------------------------------------------------------------------
  // Keyboard rendering
  // ---------------------------------------------------------------------------
  const SVG_NS = 'http://www.w3.org/2000/svg';

  function buildKeyboard() {
    const svg = el('keyboard');
    svg.innerHTML = '';
    D.keys.forEach((k) => {
      const g = document.createElementNS(SVG_NS, 'g');
      g.dataset.key = k.n;
      const r = document.createElementNS(SVG_NS, 'rect');
      r.setAttribute('x', k.x); r.setAttribute('y', k.y);
      r.setAttribute('width', Math.max(1, k.x2 - k.x)); r.setAttribute('height', Math.max(1, k.y2 - k.y));
      r.setAttribute('rx', 2.5);
      r.setAttribute('class', 'key');
      g.appendChild(r);
      const t = document.createElementNS(SVG_NS, 'text');
      t.setAttribute('x', (k.x + k.x2) / 2); t.setAttribute('y', (k.y + k.y2) / 2 - 2);
      t.setAttribute('class', 'klabel');
      t.textContent = shortLabel(k.name || ('K' + k.n));
      g.appendChild(t);
      const s = document.createElementNS(SVG_NS, 'text');
      s.setAttribute('x', (k.x + k.x2) / 2); s.setAttribute('y', (k.y + k.y2) / 2 + 7);
      s.setAttribute('class', 'ksub');
      s.textContent = '';
      g.appendChild(s);
      g.addEventListener('click', () => onKeyClick(k.n));
      svg.appendChild(g);
    });
  }

  function shortLabel(name) {
    if (!name) return '';
    if (name.includes('Num')) return name.replace('Num', 'N');
    return name;
  }

  function onKeyClick(keyN) {
    const k = KEY_BY_N[keyN];
    state.lastKeyClick = { k, t: (typeof performance !== 'undefined' ? performance.now() : Date.now()) };
    if (state.perkeyEdit && k) {
      perkeySet(k, state.perkeyColor);
      savePerkey();
      renderKeyboard();
      renderInfo();
      schedulePerkeySend();
      return;
    }
    openKeyDialog(keyN);
  }

  function renderKeyboard() {
    const svg = el('keyboard');
    Array.from(svg.querySelectorAll('g')).forEach((g) => {
      const n = parseInt(g.dataset.key, 10);
      const rect = g.querySelector('rect');
      const sub = g.querySelector('.ksub');
      const cur = getKeyRec(n);
      rect.classList.toggle('modified', isKeyModified(n));
      rect.classList.toggle('selected', state.selectedKey === n);
      if (cur) {
        const changed = isKeyModified(n);
        sub.textContent = changed ? usageName([cur.type, 0, 0, cur.usage]) : '';
        rect.classList.toggle('disabled', cur.type !== 0x20 && cur.usage === 0);
      } else {
        sub.textContent = '';
      }
    });
    if (!state.preview) clearPreviewFills();
    renderInfo();
  }

  // ---------------------------------------------------------------------------
  // LED panel rendering
  // ---------------------------------------------------------------------------
  function buildModeSelect() {
    const sel = el('led-mode');
    sel.innerHTML = '';
    D.modes.forEach((m) => {
      const o = document.createElement('option');
      o.value = String(m.id); o.textContent = m.id + ' · ' + m.name;
      sel.appendChild(o);
    });
  }

  function renderColorGroups() {
    const box = el('color-groups');
    if (!box) return;
    box.innerHTML = '';
    const s = getLedSettings();
    s.colors.forEach((c, i) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'cg-swatch' + (i === s.colorGroup ? ' active' : '');
      b.dataset.group = String(i);
      const hex = '#' + c.map((v) => v.toString(16).padStart(2, '0')).join('').toUpperCase();
      b.style.background = 'rgb(' + c[0] + ',' + c[1] + ',' + c[2] + ')';
      b.title = '颜色配置组 ' + (i + 1) + ' ' + hex;
      b.addEventListener('click', () => {
        state.colorGroup = i;
        renderLed();
        setNote('正在编辑颜色配置组 ' + (i + 1) + '（' + hex + '）');
      });
      box.appendChild(b);
    });
  }

  function renderLed() {
    if (!state.b6 || !state.b8) return;
    const s = getLedSettings();
    const m = MODE_BY_ID[s.mode] || { speed: 0, random: 0, color: 0, light: 1 };
    el('led-mode').value = String(s.mode);
    el('led-bright').value = String(Math.min(4, Math.max(1, s.brightness)));
    el('led-bright-val').textContent = String(Math.min(4, Math.max(1, s.brightness)));
    el('led-speed').value = String(Math.min(4, Math.max(1, s.speed)));
    el('led-speed-val').textContent = String(Math.min(4, Math.max(1, s.speed)));
    el('led-mix').checked = !!s.mix;
    el('row-bright').classList.toggle('hidden', m.light === 0);
    el('row-speed').classList.toggle('hidden', !m.speed);
    el('row-mix').classList.toggle('hidden', !m.random);
    el('row-color').classList.toggle('hidden', !m.color);
    if (el('row-rgb')) el('row-rgb').classList.toggle('hidden', !m.color);
    if (el('row-groups')) el('row-groups').classList.toggle('hidden', !m.color);
    const hex = '#' + s.color.map((v) => v.toString(16).padStart(2, '0')).join('');
    el('led-color').value = hex;
    el('led-color-hex').textContent = hex.toUpperCase();
    el('led-r').value = s.color[0]; el('led-g').value = s.color[1]; el('led-b').value = s.color[2];
    renderColorGroups();
    el('led-note').textContent = (m.light === 0)
      ? (s.mode === 21 ? '自定义模式：灯光由「自定义模式 · 逐键颜色」逐键控制。' : '该模式无亮度/速度/颜色参数。')
      : '';
    renderInfo();
  }

  function renderProfileButtons() {
    document.querySelectorAll('.prof').forEach((b) => {
      b.classList.toggle('active', parseInt(b.dataset.prof, 10) === state.profile);
    });
  }

  // ---------------------------------------------------------------------------
  // Macro editor rendering
  // ---------------------------------------------------------------------------
  function macroActionText(a) {
    if (a.type === 'delay') return '延时 ' + a.delay + ' ms';
    const nm = KEY_NAMES[a.usage] || ('Usage 0x' + (a.usage || 0).toString(16).padStart(2, '0'));
    return (a.type === 'up' ? '按键弹起 ' : '按键按下 ') + nm + (a.delay ? '（延时 ' + a.delay + ' ms）' : '');
  }

  function buildMacroKeySelect() {
    const sel = el('ma-key');
    if (!sel) return;
    sel.innerHTML = '';
    const items = [];
    const common = [['Esc', 0x29], ['Tab', 0x2b], ['CapsLock', 0x39], ['Backspace', 0x2a], ['Enter', 0x28], ['Space', 0x2c],
      ['Insert', 0x49], ['Home', 0x4a], ['PgUp', 0x4b], ['Delete', 0x4c], ['End', 0x4d], ['PgDn', 0x4e],
      ['Up', 0x52], ['Down', 0x51], ['Left', 0x50], ['Right', 0x4f]];
    for (let i = 0; i < 12; i++) common.push(['F' + (i + 1), 0x3a + i]);
    for (let i = 0; i < 26; i++) items.push([String.fromCharCode(65 + i), 0x04 + i]);
    for (let i = 0; i < 10; i++) items.push([String((i + 1) % 10), 0x1e + i]);
    const mods = [['Left Ctrl', 0xe0], ['Left Shift', 0xe1], ['Left Alt', 0xe2], ['Left Win', 0xe3],
      ['Right Ctrl', 0xe4], ['Right Shift', 0xe5], ['Right Alt', 0xe6], ['Right Win', 0xe7]];
    const groups = [['字母', items], ['数字', items.slice(0, 0)], ['常用键', common], ['修饰键', mods]];
    groups[1][1] = items.slice(26, 36);
    groups[0][1] = items.slice(0, 26);
    groups.forEach(([label, list]) => {
      const og = document.createElement('optgroup');
      og.label = label;
      list.forEach(([name, usage]) => {
        const o = document.createElement('option');
        o.value = String(usage); o.textContent = name;
        og.appendChild(o);
      });
      sel.appendChild(og);
    });
  }

  function renderMacro() {
    const slotsBox = el('macro-slots');
    if (!slotsBox) return;
    slotsBox.innerHTML = '';
    for (let i = 0; i < MACRO_SLOTS; i++) {
      const m = state.macros[i];
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'macro-slot' + (i === state.macroSel ? ' active' : '') + (m.actions.length ? ' used' : '');
      b.textContent = '宏 ' + (i + 1) + (m.name ? ' · ' + m.name : (m.actions.length ? ' · ' + m.actions.length + ' 项' : ''));
      b.title = m.name || ('宏 ' + (i + 1));
      b.addEventListener('click', () => { state.macroSel = i; renderMacro(); });
      slotsBox.appendChild(b);
    }
    const cur = state.macros[state.macroSel];
    if (el('macro-name')) el('macro-name').value = cur.name || '';
    const ol = el('macro-actions');
    if (!ol) { renderInfo(); return; }
    ol.innerHTML = '';
    if (!cur.actions.length) {
      const li = document.createElement('li');
      li.className = 'ma-empty';
      li.textContent = '（空宏：用上方「插入事件」添加按键按下 / 按键弹起 / 延时）';
      ol.appendChild(li);
    } else {
      cur.actions.forEach((a, idx) => {
        const li = document.createElement('li');
        const ix = document.createElement('span'); ix.className = 'ma-idx'; ix.textContent = String(idx + 1);
        const tx = document.createElement('span'); tx.className = 'ma-text'; tx.textContent = macroActionText(a);
        li.appendChild(ix); li.appendChild(tx);
        const up = document.createElement('button'); up.className = 'btn small'; up.textContent = '↑'; up.title = '上移';
        up.addEventListener('click', () => moveMacroAction(idx, -1));
        const dn = document.createElement('button'); dn.className = 'btn small'; dn.textContent = '↓'; dn.title = '下移';
        dn.addEventListener('click', () => moveMacroAction(idx, 1));
        const del = document.createElement('button'); del.className = 'btn small'; del.textContent = '删除';
        del.addEventListener('click', () => {
          cur.actions.splice(idx, 1);
          saveMacros(); renderMacro();
        });
        li.appendChild(up); li.appendChild(dn); li.appendChild(del);
        ol.appendChild(li);
      });
    }
    renderInfo();
  }

  function moveMacroAction(idx, dir) {
    const acts = state.macros[state.macroSel].actions;
    const j = idx + dir;
    if (j < 0 || j >= acts.length) return;
    const tmp = acts[idx]; acts[idx] = acts[j]; acts[j] = tmp;
    saveMacros(); renderMacro();
  }

  function addMacroAction(type) {
    const cur = state.macros[state.macroSel];
    const delay = clampNum(el('ma-delay') && el('ma-delay').value, 0, 60000, 50);
    if (type === 'delay') cur.actions.push({ type: 'delay', usage: 0, delay });
    else {
      const usage = parseInt(el('ma-key').value, 10) || 0x04;
      cur.actions.push({ type, usage, delay });
    }
    if (cur.actions.length > 60) cur.actions.length = 60;
    saveMacros(); renderMacro();
    setMacroNote('已添加到宏 ' + (state.macroSel + 1) + '（点击「写入宏到键盘」保存到键盘）');
  }

  // ---------------------------------------------------------------------------
  // Per-key colour sending
  // ---------------------------------------------------------------------------
  async function sendPerkey() {
    if (!dev.connected) throw new Error('未连接');
    if (!dev.perkey) throw new Error('设备未提供 0x08 报告接口');
    const payload = new Uint8Array(3 + PERKEY_LEDS * 3);
    payload[0] = 0x0a; payload[1] = 0x7a; payload[2] = 0x01;
    payload.set(state.perkey, 3);
    await hidSend(dev.perkey, PERKEY_REPORT, payload);
  }

  // Driver sequence for 自定义 (mode 21): read b6 -> write 0xbc -> write 0xc0 -> write b6 -> 0x08 frames.
  async function applyPerkey() {
    if (!dev.connected) throw new Error('未连接');
    await readB6();
    await sleep(30);
    state.b6[B6_MODE_OFF] = 21; // hw value of 自定义 (id 21)
    if (CUSTOM_BC && CUSTOM_BC.length === 1032) { await writeRawBlock(0xbc, 0x09, 0x40, CUSTOM_BC.subarray(8)); await sleep(40); }
    if (CUSTOM_C0 && CUSTOM_C0.length === 1032) { await writeRawBlock(0xc0, 0x09, 0x40, CUSTOM_C0.subarray(8)); await sleep(40); }
    await writeB6(state.b6);
    await sleep(40);
    await sendPerkey();
    savePerkey();
    renderLed();
  }

  let perkeyDebounce = null;
  function schedulePerkeySend() {
    if (!dev.connected || !state.autoApply) return;
    clearTimeout(perkeyDebounce);
    perkeyDebounce = setTimeout(async () => {
      try { await sendPerkey(); setPerkeyNote('已发送逐键颜色到键盘'); }
      catch (e) { setPerkeyNote('发送失败：' + e.message); }
    }, 200);
  }

  // ---------------------------------------------------------------------------
  // Device info panel
  // ---------------------------------------------------------------------------
  function renderInfo() {
    const set = (id, v) => { const e = el(id); if (e) e.textContent = v; };
    const info = state.deviceInfo;
    set('info-name', info ? info.name : '—');
    set('info-id', info
      ? info.vid.toString(16).toUpperCase().padStart(4, '0') + ':' + info.pid.toString(16).toUpperCase().padStart(4, '0')
      : '—');
    set('info-rtt', state.queryMs != null
      ? (state.queryMs < 10 ? state.queryMs.toFixed(1) : String(Math.round(state.queryMs))) + ' ms'
      : '—');
    set('info-status', state.deviceStatus && state.deviceStatus.length
      ? state.deviceStatus.map((b) => b.toString(16).padStart(2, '0')).join(' ')
      : '—');
    set('info-channels', state.channels && state.channels.length
      ? state.channels.map((c) => c.label + (c.bytes ? '（' + c.bytes + ' 字节）' : '')).join(' · ')
      : '—');
    const s = state.b6 && state.b8 ? getLedSettings() : null;
    if (s) {
      const md = MODE_BY_ID[s.mode];
      set('info-mode', s.mode + ' · ' + (md ? md.name : '?'));
      const hex = '#' + s.color.map((v) => v.toString(16).toUpperCase().padStart(2, '0')).join('');
      set('info-led', '亮度 ' + s.brightness + ' · 速度 ' + s.speed + ' · 混色 ' + (s.mix ? '开' : '关') + ' · 颜色 ' + hex);
    } else {
      set('info-mode', '—'); set('info-led', '—');
    }
    set('info-keys', state.d4
      ? D.keys.filter((k) => isKeyModified(k.n)).length + ' / ' + D.keys.length
      : '—');
    set('info-macros', state.macros.filter((m) => m.actions.length > 0).length + ' / ' + MACRO_SLOTS);
    let lit = 0;
    for (let i = 0; i < PERKEY_LEDS; i++) {
      if (state.perkey[i * 3] || state.perkey[i * 3 + 1] || state.perkey[i * 3 + 2]) lit++;
    }
    set('info-perkey', lit + ' / ' + PERKEY_LEDS + ' 灯位已设色（本机缓存）');
    set('info-cap', D.keys.length + ' 键 · ' + D.modes.length + ' 种灯效 · 每模式 ' + B8_GROUPS + ' 组颜色 · '
      + MACRO_SLOTS + ' 宏槽 × ' + MACRO_SLOT_SIZE + ' 字节 · ' + PERKEY_LEDS + ' 灯位');
  }

  // ---------------------------------------------------------------------------
  // Render all
  // ---------------------------------------------------------------------------
  function renderAll() {
    renderLed();
    renderKeyboard();
    renderProfileButtons();
    renderMacro();
    renderInfo();
    updateUiEnabled();
  }

  function updateUiEnabled() {
    const has = !!state.b6;
    ['btn-read', 'btn-apply', 'btn-export', 'btn-import', 'btn-default'].forEach((id) => { el(id).disabled = !has; });
    el('btn-read').disabled = !has || !dev.connected;
  }

  // ---------------------------------------------------------------------------
  // Key dialog
  // ---------------------------------------------------------------------------
  function usageOptions() {
    const groups = [];
    const common = [
      ['Esc', 0x29], ['Tab', 0x2b], ['CapsLock', 0x39], ['Backspace', 0x2a], ['Enter', 0x28], ['Space', 0x2c],
      ['Insert', 0x49], ['Home', 0x4a], ['PgUp', 0x4b], ['Delete', 0x4c], ['End', 0x4d], ['PgDn', 0x4e],
      ['Up', 0x52], ['Down', 0x51], ['Left', 0x50], ['Right', 0x4f], ['Menu', 0x65],
    ];
    const fn = [];
    for (let i = 0; i < 12; i++) fn.push(['F' + (i + 1), 0x3a + i]);
    const letters = [];
    for (let i = 0; i < 26; i++) letters.push([String.fromCharCode(65 + i), 0x04 + i]);
    const nums = [];
    for (let i = 0; i < 10; i++) nums.push([String((i + 1) % 10), 0x1e + i]);
    const syms = [['-', 0x2d], ['=', 0x2e], ['[', 0x2f], [']', 0x30], ['\\', 0x31], [';', 0x33], ["'", 0x34], ['`', 0x35], [',', 0x36], ['.', 0x37], ['/', 0x38]];
    const numpad = [['NumLock', 0x53], ['Num /', 0x54], ['Num *', 0x55], ['Num -', 0x56], ['Num +', 0x57], ['Num Enter', 0x58],
      ['Num 1', 0x59], ['Num 2', 0x5a], ['Num 3', 0x5b], ['Num 4', 0x5c], ['Num 5', 0x5d], ['Num 6', 0x5e],
      ['Num 7', 0x5f], ['Num 8', 0x60], ['Num 9', 0x61], ['Num 0', 0x62], ['Num .', 0x63]];
    const mods = [['Left Ctrl', 0xe0], ['Left Shift', 0xe1], ['Left Alt', 0xe2], ['Left Win', 0xe3],
      ['Right Ctrl', 0xe4], ['Right Shift', 0xe5], ['Right Alt', 0xe6], ['Right Win', 0xe7]];
    const media = [[CONSUMER_NAMES[0xcd], 0xcd], [CONSUMER_NAMES[0xb7], 0xb7], [CONSUMER_NAMES[0xb6], 0xb6], [CONSUMER_NAMES[0xb5], 0xb5],
      [CONSUMER_NAMES[0xe2], 0xe2], [CONSUMER_NAMES[0xe9], 0xe9], [CONSUMER_NAMES[0xea], 0xea],
      [CONSUMER_NAMES[0x6f], 0x6f], [CONSUMER_NAMES[0x70], 0x70], [CONSUMER_NAMES[0x21], 0x21], [CONSUMER_NAMES[0x22], 0x22], [CONSUMER_NAMES[0x23], 0x23]];
    groups.push(['常用键', [...common, ...fn]]);
    groups.push(['字母', letters]);
    groups.push(['数字', nums]);
    groups.push(['符号', syms]);
    groups.push(['小键盘', numpad]);
    groups.push(['修饰键', mods]);
    groups.push(['多媒体', media]);
    groups.push(['特殊', [['无功能', 0x00]]]);
    return { groups, mediaUsage: new Set(media.map((x) => x[1])) };
  }

  function openKeyDialog(keyN) {
    if (!state.d4) { toast('请先连接键盘并读取配置'); return; }
    state.selectedKey = keyN;
    renderKeyboard();
    const k = D.keys.find((x) => x.n === keyN);
    const cur = getKeyRec(keyN);
    el('kd-title').textContent = '按键设置 · ' + (k ? (k.name || 'K' + k.n) : 'K' + keyN);
    el('kd-cur').textContent = cur ? usageName([cur.type, 0, 0, cur.usage]) : '—';
    const sel = el('kd-select');
    sel.innerHTML = '';
    const { groups } = usageOptions();
    groups.forEach(([label, items]) => {
      const og = document.createElement('optgroup');
      og.label = label;
      items.forEach(([name, usage]) => {
        const o = document.createElement('option');
        o.value = String(usage);
        o.textContent = name + (usage ? ' (0x' + usage.toString(16) + ')' : '');
        og.appendChild(o);
      });
      sel.appendChild(og);
    });
    const ogm = document.createElement('optgroup');
    ogm.label = '宏';
    for (let i = 0; i < MACRO_SLOTS; i++) {
      const m = state.macros[i];
      const o = document.createElement('option');
      o.value = 'macro:' + i;
      o.textContent = '宏 ' + (i + 1) + (m.name ? '（' + m.name + '）' : '') + (m.actions.length ? '' : ' · 空');
      ogm.appendChild(o);
    }
    sel.appendChild(ogm);
    if (cur) {
      if (cur.type === 0x05) sel.value = 'macro:' + cur.usage;
      else sel.value = String(cur.usage);
    }
    el('key-dialog').classList.remove('hidden');
  }

  function closeKeyDialog() {
    el('key-dialog').classList.add('hidden');
    state.selectedKey = null;
    renderKeyboard();
  }

  // ---------------------------------------------------------------------------
  // Export / import
  // ---------------------------------------------------------------------------
  function exportConfig() {
    const payload = {
      app: 'ks104-web', version: 2, exportedAt: new Date().toISOString(),
      profile: state.profile + 1,
      blocks: { b6: b64enc(state.b6), b8: b64enc(state.b8), d4: b64enc(state.d4) },
      profiles: profiles.map((p) => p ? { b6: b64enc(p.b6), b8: b64enc(p.b8), d4: b64enc(p.d4) } : null),
      macros: state.macros,
      perkey: b64enc(state.perkey),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'ks104-config-profile' + (state.profile + 1) + '.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  function importConfig(text) {
    const obj = JSON.parse(text);
    if (!obj || !obj.blocks || !obj.blocks.b6 || !obj.blocks.b8 || !obj.blocks.d4) throw new Error('配置文件格式不正确');
    const b6 = b64dec(obj.blocks.b6), b8 = b64dec(obj.blocks.b8), d4 = b64dec(obj.blocks.d4);
    if (b6.length !== 1032 || b8.length !== 1032 || d4.length !== 1032) throw new Error('块长度不正确');
    state.b6 = b6; state.b8 = b8; state.d4 = d4;
    if (Array.isArray(obj.profiles) && obj.profiles.length === 3) {
      profiles = obj.profiles.map((p) => p ? { b6: b64dec(p.b6), b8: b64dec(p.b8), d4: b64dec(p.d4) } : null);
    }
    if (Array.isArray(obj.macros) && obj.macros.length === MACRO_SLOTS) {
      state.macros = obj.macros.map((m) => (m && Array.isArray(m.actions)
        ? { name: String(m.name || ''), actions: m.actions.map((a) => ({ type: a.type, usage: a.usage | 0, delay: a.delay | 0 })) }
        : { name: '', actions: [] }));
      saveMacros();
    }
    if (obj.perkey) {
      try { const u = b64dec(obj.perkey); if (u.length === PERKEY_LEDS * 3) { state.perkey = u; savePerkey(); } } catch (e) { /* ignore */ }
    }
    markDirty();
    renderAll();
  }

  function restoreDefaults() {
    if (!state.b6) return;
    // Restore the full LED block and keymap defaults from the captured reference blocks.
    state.d4 = DEFAULT_D4.slice();
    resetB6ToDefaults();
    markDirty();
    renderAll();
    toast('已恢复默认（点击「应用」写入键盘）');
  }

  function resetB6ToDefaults() {
    if (!state.b6) return;
    state.b6[B6_MODE_OFF] = 1;
    for (let m = 1; m <= 20; m++) {
      const off = b6GroupOff(m);
      state.b6[off] = 0x07; state.b6[off + 1] = 0x44;
    }
    const row = B8_ROW_OFF(1);
    state.b8[row] = 0xff; state.b8[row + 1] = 0; state.b8[row + 2] = 0;
  }

  // ---------------------------------------------------------------------------
  // Event wiring
  // ---------------------------------------------------------------------------
  function wire() {
    el('btn-connect').addEventListener('click', async () => {
      const st = el('conn-status');
      st.textContent = '连接中…'; st.className = 'status';
      try {
        await connect();
        st.textContent = '已连接（' + (dev.cmd.productName || 'KS104') + '）'; st.className = 'status on';
        el('btn-connect').textContent = '重新连接';
        await readAllFromDevice();
        toast('已连接并读取配置');
      } catch (e) {
        st.textContent = '连接失败'; st.className = 'status err';
        toast(e.message || String(e));
      }
    });

    el('btn-read').addEventListener('click', async () => {
      try { await readAllFromDevice(); toast('已从设备读取'); }
      catch (e) { toast('读取失败：' + e.message); }
    });

    el('btn-apply').addEventListener('click', async () => {
      try { await applyFull(); clearDirty(); storeCurrentProfile(); toast('已应用到键盘'); }
      catch (e) { toast('应用失败：' + e.message); }
    });

    el('led-mode').addEventListener('change', (e) => {
      setMode(parseInt(e.target.value, 10));
      renderLed(); renderKeyboard();
      scheduleLedApply();
    });
    el('led-bright').addEventListener('input', (e) => {
      const v = parseInt(e.target.value, 10);
      el('led-bright-val').textContent = String(v);
      setGroupField('brightness', v); renderInfo(); scheduleLedApply();
    });
    el('led-speed').addEventListener('input', (e) => {
      const v = parseInt(e.target.value, 10);
      el('led-speed-val').textContent = String(v);
      setGroupField('speed', v); renderInfo(); scheduleLedApply();
    });
    el('led-mix').addEventListener('change', (e) => {
      setGroupField('mix', e.target.checked); renderInfo(); scheduleLedApply();
    });
    const applyColorFromInputs = () => {
      const r = clampByte(el('led-r').value), g = clampByte(el('led-g').value), b = clampByte(el('led-b').value);
      setColor(r, g, b); renderLed(); scheduleLedApply();
    };
    el('led-color').addEventListener('input', (e) => {
      const h = e.target.value;
      setColor(parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16));
      renderLed(); scheduleLedApply();
    });
    ['led-r', 'led-g', 'led-b'].forEach((id) => el(id).addEventListener('change', applyColorFromInputs));

    if (el('preview-on')) el('preview-on').addEventListener('change', (e) => {
      state.preview = e.target.checked;
      if (!state.preview) clearPreviewFills();
    });

    // macro editor
    if (el('macro-name')) el('macro-name').addEventListener('input', (e) => {
      state.macros[state.macroSel].name = e.target.value.slice(0, 24);
      saveMacros();
      const active = document.querySelector('.macro-slot.active');
      if (active) active.textContent = '宏 ' + (state.macroSel + 1) + (e.target.value ? ' · ' + e.target.value : '');
    });
    if (el('btn-ma-down')) el('btn-ma-down').addEventListener('click', () => addMacroAction('down'));
    if (el('btn-ma-up')) el('btn-ma-up').addEventListener('click', () => addMacroAction('up'));
    if (el('btn-ma-delay')) el('btn-ma-delay').addEventListener('click', () => addMacroAction('delay'));
    if (el('btn-macro-clear')) el('btn-macro-clear').addEventListener('click', () => {
      state.macros[state.macroSel].actions = [];
      saveMacros(); renderMacro();
    });
    if (el('btn-macro-write')) el('btn-macro-write').addEventListener('click', async () => {
      try { await writeMacros(); setMacroNote('已写入宏数据块（4 × 1024 字节）到键盘'); toast('宏已写入键盘'); }
      catch (e) { setMacroNote('写入失败：' + e.message); toast('写入宏失败：' + e.message); }
    });
    if (el('btn-macro-read')) el('btn-macro-read').addEventListener('click', async () => {
      try { await readMacrosFromDevice(); setMacroNote('已从键盘读取宏'); }
      catch (e) { setMacroNote('读取失败：' + e.message); }
    });

    // per-key colours
    if (el('perkey-on')) el('perkey-on').addEventListener('change', (e) => {
      state.perkeyEdit = e.target.checked;
      setPerkeyNote(state.perkeyEdit ? '逐键编辑已开启：点击键盘布局上的按键为其上色' : '');
    });
    if (el('perkey-color')) el('perkey-color').addEventListener('input', (e) => {
      const h = e.target.value;
      state.perkeyColor = [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)];
    });
    if (el('btn-perkey-fill')) el('btn-perkey-fill').addEventListener('click', () => {
      for (let i = 0; i < PERKEY_LEDS; i++) { state.perkey[i * 3] = state.perkeyColor[0]; state.perkey[i * 3 + 1] = state.perkeyColor[1]; state.perkey[i * 3 + 2] = state.perkeyColor[2]; }
      savePerkey();
      renderInfo();
      schedulePerkeySend();
      setPerkeyNote('已填充全部 126 个灯位');
    });
    if (el('btn-perkey-clear')) el('btn-perkey-clear').addEventListener('click', () => {
      state.perkey.fill(0);
      savePerkey();
      renderInfo();
      schedulePerkeySend();
      setPerkeyNote('已清空逐键颜色');
    });
    if (el('btn-perkey-send')) el('btn-perkey-send').addEventListener('click', async () => {
      try { await applyPerkey(); setPerkeyNote('已切换到自定义模式并发送逐键颜色'); toast('已发送逐键颜色'); }
      catch (e) { setPerkeyNote('发送失败：' + e.message); toast('发送失败：' + e.message); }
    });

    document.querySelectorAll('.prof').forEach((b) => {
      b.addEventListener('click', () => switchProfile(parseInt(b.dataset.prof, 10)));
    });

    el('auto-apply').addEventListener('change', (e) => { state.autoApply = e.target.checked; });

    el('btn-export').addEventListener('click', exportConfig);
    el('btn-import').addEventListener('click', () => el('file-import').click());
    el('file-import').addEventListener('change', async (e) => {
      const f = e.target.files && e.target.files[0];
      if (!f) return;
      try { importConfig(await f.text()); toast('已导入配置（点击「应用」写入键盘）'); }
      catch (err) { toast('导入失败：' + err.message); }
      e.target.value = '';
    });

    el('btn-default').addEventListener('click', restoreDefaults);

    // key dialog
    el('kd-close').addEventListener('click', closeKeyDialog);
    el('kd-cancel').addEventListener('click', closeKeyDialog);
    el('kd-ok').addEventListener('click', () => {
      const v = el('kd-select').value;
      if (state.selectedKey != null) {
        if (v.startsWith('macro:')) assignMacro(state.selectedKey, parseInt(v.slice(6), 10));
        else assignKey(state.selectedKey, parseInt(v, 10), 'function');
      }
      closeKeyDialog();
      renderKeyboard();
      toast('已修改按键（点击「应用」写入键盘）');
    });
    el('kd-reset').addEventListener('click', () => {
      if (state.selectedKey != null) assignKey(state.selectedKey, 0, 'default');
      closeKeyDialog();
      renderKeyboard();
      toast('已恢复该键默认（点击「应用」写入键盘）');
    });
    el('key-dialog').addEventListener('click', (e) => { if (e.target.id === 'key-dialog') closeKeyDialog(); });
    window.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeKeyDialog(); });

    // WebHID hotplug
    if (navigator.hid) {
      navigator.hid.addEventListener('disconnect', (e) => {
        if (e.device === dev.cmd || e.device === dev.data) {
          dev.connected = false;
          el('conn-status').textContent = '未连接'; el('conn-status').className = 'status off';
          updateUiEnabled();
        }
      });
    }
  }

  function clampByte(v) {
    const n = parseInt(v, 10);
    if (isNaN(n)) return 0;
    return Math.max(0, Math.min(255, n));
  }
  function clampNum(v, lo, hi, dflt) {
    const n = parseInt(v, 10);
    if (isNaN(n)) return dflt;
    return Math.max(lo, Math.min(hi, n));
  }

  // ---------------------------------------------------------------------------
  // Boot
  // ---------------------------------------------------------------------------
  function boot() {
    if (!window.KS104_DATA) { el('conn-status').textContent = '缺少 data.js'; return; }
    if (!navigator.hid) el('unsupported').classList.remove('hidden');
    buildModeSelect();
    buildKeyboard();
    buildMacroKeySelect();
    wire();
    // Load last stored profile (index 0) if any, so UI is usable offline
    if (profiles[state.profile]) {
      const p = profiles[state.profile];
      state.b6 = p.b6.slice(); state.b8 = p.b8.slice(); state.d4 = p.d4.slice();
    }
    renderAll();
    startPreview();
  }

  // Developer/debug hook (used by selftest.html)
  window.__ks104 = { state, getMode, getLedSettings, previewContext, previewColor, encodeMacro, decodeMacro, KEY_BY_N };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
