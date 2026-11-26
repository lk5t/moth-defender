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
    } else if (m.type === 'cmd') {
      parentPort.postMessage({ id: m.id, result: { threats: scanner.scanCommandLine(m.cmd, m.label) } });
    }
  } catch (e) {
    parentPort.postMessage({ id: m.id, error: e.message });
  }
});
