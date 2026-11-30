#!/usr/bin/env node
/**
 * lumix_fw_tool.mjs — Universal Panasonic Lumix UPD Mode 2 Firmware Toolkit
 *
 * Verified bit-for-bit (MD5 + SHA-256 roundtrip) on:
 *   - Panasonic Lumix DMC-TZ6 / DMC-ZS1 (Venus Engine IV, v1.20 / v1.30)
 *   - Panasonic Lumix DMC-FZ45 / DMC-FZ40 (Venus Engine HD II, v1.1)
 *   - Compatible with Panasonic Lumix MN103S / AM33 cameras using UPD Mode 2 (encMode=1, hashMode=2)
 *
 * Cipher specification (reversed & verified from MN103S firmware):
 *   - PRNG: Standard MT19937 (N=624, M=397, MATRIX_A=0x9908b0df)
 *   - Seed: init_by_array() with 16-byte Little-Endian key (default master key: 0c9ef8efe6cd114f1f441e3e6735c285)
 *   - Stream rule on each 32-bit LE plaintext word P_i starting at 0x200:
 *       C_i = P_i ^ temper(W[idx])
 *       idx += 1 + (popcount32(P_i) & 1)   // skip 1 extra MT19937 word on odd bit-parity
 *   - Integrity hash at 0x040..0x04F: MD5(Plaintext[payloadOffset .. payloadOffset + payloadLength])
 *
 * Usage:
 *   node lumix_fw_tool.mjs info     <firmware.bin>
 *   node lumix_fw_tool.mjs decrypt  <firmware.bin> [out_decrypted.bin] [--key <32-hex>]
 *   node lumix_fw_tool.mjs encrypt  <decrypted.bin> [out_encrypted.bin] [--version X.YY] [--key <32-hex>]
 *   node lumix_fw_tool.mjs unpack   <decrypted.bin> [out_dir]
 *   node lumix_fw_tool.mjs repack   <base_decrypted.bin> <partitions_dir> [out_decrypted.bin]
 *   node lumix_fw_tool.mjs wrap-elf <01_program.bin> [out.elf] [auto|0x77900000]
 *   node lumix_fw_tool.mjs scan     <decrypted.bin>
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const DEFAULT_KEY_HEX = '0c9ef8efe6cd114f1f441e3e6735c285';

function temper(y) {
  y = y >>> 0;
  y ^= y >>> 11;
  y ^= ((y << 7) & 0x9d2c5680) >>> 0;
  y ^= ((y << 15) & 0xefc60000) >>> 0;
  y ^= y >>> 18;
  return y >>> 0;
}

function popcnt32(x) {
  x = x >>> 0;
  x = x - ((x >>> 1) & 0x55555555);
  x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
  return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

function buildMtStream(maxWords, keyHex = DEFAULT_KEY_HEX) {
  const cleanHex = keyHex.replace(/^0x/i, '').trim();
  if (!/^[0-9a-fA-F]+$/.test(cleanHex) || cleanHex.length === 0 || (cleanHex.length % 8) !== 0) {
    throw new Error(`Invalid MT19937 key hex (must be multiple of 4 bytes): ${keyHex}`);
  }
  const keyBuf = Buffer.from(cleanHex, 'hex');
  const keyLen = keyBuf.length >>> 2;
  const initKey = new Uint32Array(keyLen);
  for (let i = 0; i < keyLen; i++) initKey[i] = keyBuf.readUInt32LE(i * 4);

  const mt = new Uint32Array(624);
  mt[0] = 19650218;
  for (let i = 1; i < 624; i++) {
    mt[i] = (Math.imul(1812433253, mt[i - 1] ^ (mt[i - 1] >>> 30)) + i) >>> 0;
  }

  let i = 1, j = 0, k = Math.max(624, keyLen);
  for (; k > 0; k--) {
    mt[i] = ((mt[i] ^ Math.imul(mt[i - 1] ^ (mt[i - 1] >>> 30), 1664525)) + initKey[j] + j) >>> 0;
    i++; j++;
    if (i >= 624) { mt[0] = mt[623]; i = 1; }
    if (j >= keyLen) j = 0;
  }
  for (k = 623; k > 0; k--) {
    mt[i] = ((mt[i] ^ Math.imul(mt[i - 1] ^ (mt[i - 1] >>> 30), 1566083941)) - i) >>> 0;
    i++;
    if (i >= 624) { mt[0] = mt[623]; i = 1; }
  }
  mt[0] = 0x80000000 >>> 0;

  // Initial twist (MT19937 starts with index = 624)
  for (let idx = 0; idx < 624; idx++) {
    const y = ((mt[idx] & 0x80000000) | (mt[(idx + 1) % 624] & 0x7fffffff)) >>> 0;
    mt[idx] = (mt[(idx + 397) % 624] ^ (y >>> 1) ^ ((y & 1) ? 0x9908b0df : 0)) >>> 0;
  }

  const W = new Uint32Array(maxWords);
  W.set(mt, 0);
  for (let m = 624; m < maxWords; m++) {
    const y = ((W[m - 624] & 0x80000000) | (W[m - 623] & 0x7fffffff)) >>> 0;
    W[m] = (W[m - 227] ^ (y >>> 1) ^ ((y & 1) ? 0x9908b0df : 0)) >>> 0;
  }
  return W;
}

function shannonEntropy(buf) {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] > 0) {
      const p = counts[i] / buf.length;
      h -= p * Math.log2(p);
    }
  }
  return h;
}

function parseUpdHeader(buf) {
  if (buf.length < 0x200) throw new Error('File too small (< 0x200 bytes).');
  const magic = buf.subarray(0x00, 0x04).toString('ascii');
  if (magic !== 'UPD\0') {
    throw new Error(`Invalid magic: expected "UPD\\0", got ${JSON.stringify(magic)}`);
  }
  const modelRaw = buf.subarray(0x0c, 0x1c);
  const z = modelRaw.indexOf(0);
  const fwVersionBcd = buf.readUInt16LE(0x1e);
  return {
    headerSize: buf.readUInt32LE(0x04),
    formatVerHex: '0x' + buf.readUInt32LE(0x08).toString(16).padStart(8, '0'),
    modelId: modelRaw.subarray(0, z === -1 ? 16 : z).toString('ascii'),
    platformCode: buf.readUInt16LE(0x1c),
    fwVersionBcd,
    fwVersionStr: `${(fwVersionBcd >> 8).toString(16)}.${(fwVersionBcd & 0xff).toString(16).padStart(2, '0')}`,
    hashMode: buf.readUInt32LE(0x2c),
    encMode: buf.readUInt32LE(0x34),
    payloadOffset: buf.readUInt32LE(0x38),
    payloadLength: buf.readUInt32LE(0x3c),
    md5Expected: buf.subarray(0x40, 0x50).toString('hex'),
  };
}

function parsePartitions(plain) {
  const info = parseUpdHeader(plain);
  const ptBase = info.payloadOffset + 0x200; // typically 0x400
  const count = plain.readUInt32LE(ptBase);
  if (count === 0 || count > 64) {
    throw new Error(`Unexpected partition count (${count}) at 0x${ptBase.toString(16)} — is the file decrypted?`);
  }
  const parts = [];
  for (let i = 0; i < count; i++) {
    const base = ptBase + 4 + i * 24;
    const nameRaw = plain.subarray(base, base + 12);
    const z = nameRaw.indexOf(0);
    const name = nameRaw.subarray(0, z === -1 ? 12 : z).toString('ascii');
    const relOff = plain.readUInt32LE(base + 12);
    const size = plain.readUInt32LE(base + 16);
    const flashAddr = plain.readUInt32LE(base + 20);
    const fileOff = info.payloadOffset + relOff;
    parts.push({ index: i, name, relOff, fileOff, size, flashAddr });
  }
  return parts;
}

function detectProgramVma(rawCode) {
  // MN103S / AM33 reset vector pattern: FC DD <uint32_le addr> (MOV imm32, A0)
  if (rawCode.length >= 6 && rawCode[0] === 0xfc && (rawCode[1] === 0xdd || rawCode[1] === 0xdc)) {
    const entry = rawCode.readUInt32LE(2);
    if (entry >= 0x40000000 && entry < 0x90000000) {
      return (entry & 0xffff0000) >>> 0;
    }
  }
  return 0x77900000;
}

function getFlag(flagName) {
  const idx = process.argv.indexOf(flagName);
  return idx !== -1 && idx + 1 < process.argv.length ? process.argv[idx + 1] : null;
}

function cmdInfo(filePath) {
  const buf = fs.readFileSync(filePath);
  const info = parseUpdHeader(buf);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const payload = buf.subarray(info.payloadOffset, info.payloadOffset + info.payloadLength);
  const crc32 = (zlib.crc32(payload) >>> 0).toString(16).padStart(8, '0');
  const entropy = shannonEntropy(payload);
  console.log('=== PANASONIC LUMIX UNIVERSAL UPD INSPECTOR ===');
  console.log(`File                  : ${path.resolve(filePath)} (${buf.length} bytes / 0x${buf.length.toString(16)})`);
  console.log(`Model / Platform      : "${info.modelId}" (0x${info.platformCode.toString(16).padStart(4, '0')})`);
  console.log(`Firmware Version BCD  : v${info.fwVersionStr} (0x${info.fwVersionBcd.toString(16).padStart(4, '0')})`);
  console.log(`Format / Enc / Hash   : ${info.formatVerHex} / encMode=${info.encMode} / hashMode=${info.hashMode}`);
  console.log(`Payload Range         : 0x${info.payloadOffset.toString(16)} .. +0x${info.payloadLength.toString(16)}`);
  console.log(`Expected MD5 (@0x040) : ${info.md5Expected}`);
  console.log(`SHA-256 (file)        : ${sha256}`);
  console.log(`CRC-32 (payload)      : 0x${crc32}`);
  console.log(`Entropy (payload)     : ${entropy.toFixed(4)} bits/byte (${entropy > 7.9 ? 'ENCRYPTED' : 'DECRYPTED/PLAIN'})`);
}

function cmdDecrypt(inPath, outPath, keyHex) {
  const enc = fs.readFileSync(inPath);
  const info = parseUpdHeader(enc);
  if (info.encMode !== 1) {
    console.warn(`Warning: header encMode is ${info.encMode} (expected 1 for UPD Mode 2). Proceeding anyway...`);
  }
  const nWords = info.payloadLength >>> 2;
  const W = buildMtStream(Math.ceil(nWords * 1.6) + 1024, keyHex);
  const out = Buffer.from(enc);

  let idx = 0;
  for (let i = 0; i < nWords; i++) {
    const off = info.payloadOffset + i * 4;
    const c = enc.readUInt32LE(off);
    const p = (c ^ temper(W[idx])) >>> 0;
    out.writeUInt32LE(p, off);
    idx += 1 + (popcnt32(p) & 1);
  }

  const md5Actual = crypto.createHash('md5')
    .update(out.subarray(info.payloadOffset, info.payloadOffset + info.payloadLength))
    .digest('hex');
  const ok = md5Actual === info.md5Expected;
  fs.writeFileSync(outPath, out);
  console.log(`Decrypted image written : ${path.resolve(outPath)}`);
  console.log(`Model / Version         : ${info.modelId} v${info.fwVersionStr}`);
  console.log(`Expected MD5 (@0x040)   : ${info.md5Expected}`);
  console.log(`Actual MD5 (plaintext)  : ${md5Actual} -> ${ok ? 'INTEGRITY 100% VERIFIED!' : 'MISMATCH!'}`);
  if (!ok) process.exit(2);
}

function cmdEncrypt(inPlainPath, outEncPath, newVerStr, keyHex) {
  const plain = Buffer.from(fs.readFileSync(inPlainPath));
  const info = parseUpdHeader(plain);

  if (newVerStr) {
    const [maj, min = '00'] = newVerStr.split('.');
    const oldBcd = info.fwVersionBcd;
    const newBcd = ((parseInt(maj, 16) & 0xff) << 8) | (parseInt(min.padEnd(2, '0'), 16) & 0xff);
    plain.writeUInt16LE(newBcd, 0x01e);
    const innerVerOff = info.payloadOffset + 0x12; // 0x212
    if (plain.readUInt16LE(innerVerOff) === oldBcd) {
      plain.writeUInt16LE(newBcd, innerVerOff);
    }
    if (plain.length > 0x4e02 && plain.readUInt16LE(0x4e00) === oldBcd) {
      plain.writeUInt16LE(newBcd, 0x4e00);
    }
    console.log(`Version BCD updated: 0x${oldBcd.toString(16).padStart(4, '0')} -> 0x${newBcd.toString(16).padStart(4, '0')} (v${newVerStr})`);
  }

  const md5Plain = crypto.createHash('md5')
    .update(plain.subarray(info.payloadOffset, info.payloadOffset + info.payloadLength))
    .digest();
  md5Plain.copy(plain, 0x040);

  const nWords = info.payloadLength >>> 2;
  const W = buildMtStream(Math.ceil(nWords * 1.6) + 1024, keyHex);
  const out = Buffer.from(plain);

  let idx = 0;
  for (let i = 0; i < nWords; i++) {
    const off = info.payloadOffset + i * 4;
    const p = plain.readUInt32LE(off);
    const c = (p ^ temper(W[idx])) >>> 0;
    out.writeUInt32LE(c, off);
    idx += 1 + (popcnt32(p) & 1);
  }

  fs.writeFileSync(outEncPath, out);
  const sha256 = crypto.createHash('sha256').update(out).digest('hex');
  console.log(`Encrypted image written : ${path.resolve(outEncPath)}`);
  console.log(`MD5 stored (@0x040)     : ${md5Plain.toString('hex')}`);
  console.log(`SHA-256 (final)         : ${sha256}`);
}

function cmdUnpack(inPlainPath, outDir) {
  const plain = fs.readFileSync(inPlainPath);
  const parts = parsePartitions(plain);
  fs.mkdirSync(outDir, { recursive: true });
  const manifest = [];

  for (const p of parts) {
    const outFile = `${String(p.index).padStart(2, '0')}_${p.name}.bin`;
    if (p.size > 0) {
      fs.writeFileSync(path.join(outDir, outFile), plain.subarray(p.fileOff, p.fileOff + p.size));
    }
    manifest.push({
      index: p.index,
      name: p.name,
      fileOffsetHex: '0x' + p.fileOff.toString(16),
      size: p.size,
      flashAddrHex: '0x' + p.flashAddr.toString(16).padStart(8, '0'),
      file: p.size > 0 ? outFile : null,
    });
    console.log(`  [${String(p.index).padStart(2, '0')}] ${p.name.padEnd(11)} offset=0x${p.fileOff.toString(16).padStart(6, '0')}  size=0x${p.size.toString(16).padStart(6, '0')}  flash=0x${p.flashAddr.toString(16).padStart(8, '0')}`);
  }
  fs.writeFileSync(path.join(outDir, 'partitions.json'), JSON.stringify(manifest, null, 2));
  console.log(`${parts.length} partitions extracted to: ${path.resolve(outDir)}`);
}

function cmdRepack(basePlainPath, partsDir, outPlainPath) {
  const out = Buffer.from(fs.readFileSync(basePlainPath));
  const parts = parsePartitions(out);
  let patched = 0;

  for (const p of parts) {
    if (p.size === 0) continue;
    const partPath = path.join(partsDir, `${String(p.index).padStart(2, '0')}_${p.name}.bin`);
    if (!fs.existsSync(partPath)) continue;
    const data = fs.readFileSync(partPath);
    if (data.length !== p.size) {
      throw new Error(`Partition ${p.name} size mismatch: expected ${p.size} bytes, got ${data.length} bytes.`);
    }
    data.copy(out, p.fileOff);
    patched++;
  }

  fs.writeFileSync(outPlainPath, out);
  console.log(`Repacked ${patched} partitions into: ${path.resolve(outPlainPath)}`);
}

function cmdWrapElf(rawPath, outElfPath, baseArg = 'auto') {
  const rawCode = fs.readFileSync(rawPath);
  const baseAddr = (baseArg === 'auto' ? detectProgramVma(rawCode) : Number(baseArg)) >>> 0;
  const bssAddr = ((baseAddr + rawCode.length + 0xffff) & 0xffff0000) >>> 0;
  const codeOffset = 0x1000;
  const shstrtab = Buffer.from('\0.text\0.sdram_bss\0.mmio\0.shstrtab\0', 'ascii');
  const shstrOffset = codeOffset + rawCode.length;
  const shdrOffset = (shstrOffset + shstrtab.length + 3) & ~3;
  const shdrCount = 5;
  const elf = Buffer.alloc(shdrOffset + shdrCount * 40, 0);

  elf.writeUInt8(0x7f, 0); elf.write('ELF', 1, 'ascii');
  elf.writeUInt8(1, 4); elf.writeUInt8(1, 5); elf.writeUInt8(1, 6);
  elf.writeUInt16LE(2, 16);  // ET_EXEC
  elf.writeUInt16LE(89, 18); // EM_MN10300
  elf.writeUInt32LE(1, 20);
  elf.writeUInt32LE(baseAddr, 24);
  elf.writeUInt32LE(52, 28);
  elf.writeUInt32LE(shdrOffset, 32);
  elf.writeUInt16LE(52, 40);
  elf.writeUInt16LE(32, 42);
  elf.writeUInt16LE(3, 44);
  elf.writeUInt16LE(40, 46);
  elf.writeUInt16LE(shdrCount, 48);
  elf.writeUInt16LE(4, 50);

  const phdrs = [
    [1, codeOffset, baseAddr, baseAddr, rawCode.length, rawCode.length, 5, 0x1000],
    [1, 0, bssAddr, bssAddr, 0, 0x00400000, 6, 0x1000],
    [1, 0, 0x9c000000, 0x9c000000, 0, 0x00100000, 6, 0x1000],
  ];
  phdrs.forEach((ph, idx) => ph.forEach((v, j) => elf.writeUInt32LE(v >>> 0, 52 + idx * 32 + j * 4)));

  rawCode.copy(elf, codeOffset);
  shstrtab.copy(elf, shstrOffset);

  const shdrs = [
    [1, 1, 6, baseAddr, codeOffset, rawCode.length, 4],
    [7, 8, 3, bssAddr, shstrOffset, 0x00400000, 4],
    [18, 8, 3, 0x9c000000, shstrOffset, 0x00100000, 4],
    [24, 3, 0, 0, shstrOffset, shstrtab.length, 1],
  ];
  shdrs.forEach((sh, idx) => {
    const s = shdrOffset + (idx + 1) * 40;
    elf.writeUInt32LE(sh[0], s + 0);
    elf.writeUInt32LE(sh[1], s + 4);
    elf.writeUInt32LE(sh[2], s + 8);
    elf.writeUInt32LE(sh[3] >>> 0, s + 12);
    elf.writeUInt32LE(sh[4], s + 16);
    elf.writeUInt32LE(sh[5], s + 20);
    elf.writeUInt32LE(sh[6], s + 32);
  });

  fs.writeFileSync(outElfPath, elf);
  console.log(`ELF32 EM_MN10300 written: ${path.resolve(outElfPath)} (base=0x${baseAddr.toString(16)}, bss=0x${bssAddr.toString(16)})`);
}

function cmdScan(inPlainPath) {
  const plain = fs.readFileSync(inPlainPath);
  const info = parseUpdHeader(plain);
  const parts = parsePartitions(plain);
  console.log(`=== LUMIX FIRMWARE X-RAY: ${info.modelId} v${info.fwVersionStr} ===`);
  console.log(`Partitions: ${parts.length}`);

  const progPart = parts.find(p => p.name === 'program');
  if (progPart) {
    const prog = plain.subarray(progPart.fileOff, progPart.fileOff + progPart.size);
    const vma = detectProgramVma(prog);
    let lastNonFF = prog.length - 1;
    while (lastNonFF >= 0 && prog[lastNonFF] === 0xff) lastNonFF--;
    const caveBytes = prog.length - 1 - lastNonFF;
    console.log(`Program VMA (detected): 0x${vma.toString(16)}`);
    console.log(`Free Code Cave (0xFF) : 0x${(lastNonFF + 1).toString(16)}..0x${(prog.length - 1).toString(16)} (${(caveBytes / 1024).toFixed(1)} KB)`);

    const needles = ['DMC-', '.upd', '.AHX', 'FIRMWARE.BIN', 'ROMDATA.BIN', 'SETUP.ADJ', '.RW2', '.RAW', 'AVCHD'];
    for (const n of needles) {
      let pos = 0, hits = [];
      while ((pos = prog.indexOf(n, pos)) !== -1 && hits.length < 3) {
        let s = pos; while (s > 0 && prog[s - 1] >= 0x20 && prog[s - 1] < 0x7f && pos - s < 24) s--;
        let e = pos + n.length; while (e < prog.length && prog[e] >= 0x20 && prog[e] < 0x7f && e - pos < 40) e++;
        hits.push(`0x${pos.toString(16)}:${JSON.stringify(prog.subarray(s, e).toString('ascii'))}`);
        pos += n.length;
      }
      if (hits.length) console.log(`  ${n.padEnd(13)} -> ${hits.join(', ')}`);
    }
  }

  const osdPart = parts.find(p => p.name === 'osdover');
  if (osdPart) {
    const osd = plain.subarray(osdPart.fileOff, osdPart.fileOff + osdPart.size);
    const batPos = osd.indexOf(Buffer.from('THIS BATTERY CANNOT', 'utf16le'));
    console.log(`OSD Magic / Battery   : 0x${osd.readUInt32LE(0).toString(16).padStart(8, '0')} / lockout @ ${batPos !== -1 ? '0x' + batPos.toString(16) : 'not found'}`);
  }
}

const [, , cmd, a1, a2, a3] = process.argv;
const keyHex = getFlag('--key') || DEFAULT_KEY_HEX;

if (!cmd || cmd === '--help' || cmd === '-h') {
  console.log('Usage: node lumix_fw_tool.mjs <info|decrypt|encrypt|unpack|repack|wrap-elf|scan> [args...] [--version X.YY] [--key <32-hex>]');
  process.exit(0);
}

if (cmd === 'info') cmdInfo(a1);
else if (cmd === 'decrypt') cmdDecrypt(a1, a2 || a1.replace(/\.bin$/i, '_DECRYPTED.bin'), keyHex);
else if (cmd === 'encrypt') cmdEncrypt(a1, a2 || a1.replace(/_DECRYPTED\.bin$/i, '_CUSTOM.bin'), getFlag('--version'), keyHex);
else if (cmd === 'unpack') cmdUnpack(a1, a2 || 'decrypted_partitions');
else if (cmd === 'repack') cmdRepack(a1, a2 || 'decrypted_partitions', a3 || a1.replace(/\.bin$/i, '_REPACKED.bin'));
else if (cmd === 'wrap-elf') cmdWrapElf(a1, a2 || a1.replace(/\.bin$/i, '.elf'), a3 || 'auto');
else if (cmd === 'scan') cmdScan(a1);
else {
  console.error(`Unknown command: ${cmd}`);
  process.exit(1);
}
