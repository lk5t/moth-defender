'use strict';
// Long-lived real-time protection thread: on-access file scans and command-line inspection.
const { parentPort, workerData } = require('worker_threads');
const { Scanner } = require('./scanner');
const definitions = require('./definitions');

let scanner;
function reload(settings) {
  const defs = definitions.load(workerData.bundledDefs, workerData.userDefs);
  scanner = new Scanner(defs, settings || workerData.settings);
}
reload();

parentPort.on('message', async (m) => {
  if (m.type === 'reload') { reload(m.settings); return; }
  try {
    if (m.type === 'file') {
      const r = await scanner.scanFile(m.path);
      parentPort.postMessage({ id: m.id, result: r });
    } else if (m.type === 'content') {
      // AMSI content: script text exactly as the script host will run it (usually UTF-16LE).
      const buf = Buffer.from(m.data);
      const hash = require('crypto').createHash('sha256').update(buf).digest('hex');
      const r = scanner.analyzeBuffer(buf, `amsi:${m.appName || 'script'}.ps1`, hash, 0);
      parentPort.postMessage({ id: m.id, result: { threats: r.threats, sha256: hash } });
    } else if (m.type === 'cmd') {
      parentPort.postMessage({ id: m.id, result: scanner.scanCommandLine(m.cmd, m.label) });
    }
  } catch (e) {
    parentPort.postMessage({ id: m.id, error: e.message });
  }
});
