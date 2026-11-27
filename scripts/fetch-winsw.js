'use strict';
// Downloads the WinSW service wrapper (pinned version + SHA-256) used to run the protection
// engine as a Windows service. Output: build/service/MothDefenderService.exe
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const URL = 'https://github.com/winsw/winsw/releases/download/v2.12.0/WinSW.NET461.exe';
const SHA256 = 'b5066b7bbdfba1293e5d15cda3caaea88fbeab35bd5b38c41c913d492aadfc4f';
const OUT = path.join(__dirname, '..', 'build', 'service', 'MothDefenderService.exe');

(async () => {
  const ok = (buf) => crypto.createHash('sha256').update(buf).digest('hex') === SHA256;
  if (fs.existsSync(OUT) && ok(fs.readFileSync(OUT))) { console.log('WinSW already present'); return; }
  const res = await fetch(URL);
  if (!res.ok) throw new Error(`WinSW download failed: HTTP ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (!ok(buf)) throw new Error('WinSW checksum mismatch; refusing to bundle it');
  fs.writeFileSync(OUT, buf);
  console.log('WinSW downloaded and verified');
})().catch((e) => { console.error(e.message); process.exit(1); });
