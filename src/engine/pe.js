'use strict';
// Minimal, defensive Portable Executable (PE32/PE32+) parser used for static heuristics.

function entropy(buf, start = 0, end = buf.length) {
  const len = end - start;
  if (len <= 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = start; i < end; i++) counts[buf[i]]++;
  let e = 0;
  for (let i = 0; i < 256; i++) {
    if (!counts[i]) continue;
    const p = counts[i] / len;
    e -= p * Math.log2(p);
  }
  return e;
}

function readCString(buf, off, max = 256) {
  if (off < 0 || off >= buf.length) return '';
  let end = off;
  while (end < buf.length && end - off < max && buf[end] !== 0) end++;
  return buf.toString('latin1', off, end);
}

const SCN_CNT_CODE = 0x00000020;
const SCN_MEM_EXECUTE = 0x20000000;
const SCN_MEM_WRITE = 0x80000000;

function parsePE(buf) {
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff + 24 > buf.length || buf.readUInt32LE(peOff) !== 0x00004550) return null;

  const machine = buf.readUInt16LE(peOff + 4);
  const numSections = buf.readUInt16LE(peOff + 6);
  const timestamp = buf.readUInt32LE(peOff + 8);
  const optSize = buf.readUInt16LE(peOff + 20);
  const characteristics = buf.readUInt16LE(peOff + 22);
  const optOff = peOff + 24;
  if (optOff + optSize > buf.length || optSize < 0x60) return null;

  const magic = buf.readUInt16LE(optOff);
  const is64 = magic === 0x20b;
  const entryPoint = buf.readUInt32LE(optOff + 16);
  const subsystem = buf.readUInt16LE(optOff + 68);
  const dllChars = buf.readUInt16LE(optOff + 70);
  const ddOff = optOff + (is64 ? 112 : 96);
  const numDirs = Math.min(buf.readUInt32LE(optOff + (is64 ? 108 : 92)), 16);
  const dirs = [];
  for (let i = 0; i < numDirs; i++) {
    const o = ddOff + i * 8;
    if (o + 8 > buf.length) break;
    dirs.push({ rva: buf.readUInt32LE(o), size: buf.readUInt32LE(o + 4) });
  }

  const sections = [];
  const secOff = optOff + optSize;
  for (let i = 0; i < Math.min(numSections, 96); i++) {
    const o = secOff + i * 40;
    if (o + 40 > buf.length) break;
    const name = buf.toString('latin1', o, o + 8).replace(/\0+$/, '');
    const vsize = buf.readUInt32LE(o + 8);
    const va = buf.readUInt32LE(o + 12);
    const rawSize = buf.readUInt32LE(o + 16);
    const rawPtr = buf.readUInt32LE(o + 20);
    const chars = buf.readUInt32LE(o + 36);
    const start = Math.min(rawPtr, buf.length);
    const end = Math.min(rawPtr + rawSize, buf.length);
    sections.push({
      name, vsize, va, rawSize, rawPtr, chars,
      entropy: entropy(buf, start, end),
      executable: !!(chars & SCN_MEM_EXECUTE) || !!(chars & SCN_CNT_CODE),
      writable: !!(chars & SCN_MEM_WRITE),
    });
  }

  const rvaToOff = (rva) => {
    for (const s of sections) {
      const span = Math.max(s.vsize, s.rawSize);
      if (rva >= s.va && rva < s.va + span) {
        const off = rva - s.va + s.rawPtr;
        return off < buf.length ? off : -1;
      }
    }
    return rva < buf.length ? rva : -1;
  };

  // Imports
  const imports = {};
  let importCount = 0;
  const impDir = dirs[1];
  if (impDir && impDir.rva) {
    let desc = rvaToOff(impDir.rva);
    for (let n = 0; desc >= 0 && desc + 20 <= buf.length && n < 512; n++, desc += 20) {
      const oft = buf.readUInt32LE(desc);
      const nameRva = buf.readUInt32LE(desc + 12);
      const ft = buf.readUInt32LE(desc + 16);
      if (!nameRva && !ft) break;
      const dll = readCString(buf, rvaToOff(nameRva)).toLowerCase();
      if (!dll) continue;
      const fns = imports[dll] || (imports[dll] = []);
      let thunk = rvaToOff(oft || ft);
      const step = is64 ? 8 : 4;
      for (let k = 0; thunk >= 0 && thunk + step <= buf.length && k < 4096; k++, thunk += step) {
        let ordinal = false;
        let val;
        if (is64) {
          const lo = buf.readUInt32LE(thunk);
          const hi = buf.readUInt32LE(thunk + 4);
          if (!lo && !hi) break;
          ordinal = (hi & 0x80000000) !== 0;
          val = lo;
        } else {
          val = buf.readUInt32LE(thunk);
          if (!val) break;
          ordinal = (val & 0x80000000) !== 0;
        }
        if (ordinal) { fns.push('#' + (val & 0xffff)); importCount++; continue; }
        const nOff = rvaToOff(val);
        if (nOff < 0) continue;
        const fn = readCString(buf, nOff + 2);
        if (fn) { fns.push(fn); importCount++; }
      }
    }
  }

  let lastEnd = 0;
  for (const s of sections) lastEnd = Math.max(lastEnd, s.rawPtr + s.rawSize);
  const overlaySize = lastEnd && buf.length > lastEnd ? buf.length - lastEnd : 0;

  const epSection = sections.find((s) => entryPoint >= s.va && entryPoint < s.va + Math.max(s.vsize, s.rawSize));
  const certDir = dirs[4];

  return {
    machine, is64, numSections, timestamp, characteristics, entryPoint, subsystem, dllChars,
    isDll: !!(characteristics & 0x2000),
    isDriver: subsystem === 1,
    sections, imports, importCount, overlayOffset: lastEnd, overlaySize,
    epSection: epSection ? epSection.name : null,
    epSectionIndex: epSection ? sections.indexOf(epSection) : -1,
    hasSignature: !!(certDir && certDir.rva && certDir.size),
    hasDotNet: !!(dirs[14] && dirs[14].rva),
  };
}

module.exports = { parsePE, entropy };
