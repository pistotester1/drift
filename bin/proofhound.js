#!/usr/bin/env node
// ProofHound CLI launcher. Node prints the SQLite ExperimentalWarning before the
// 'warning' event in some versions, so filter it at emitWarning as well.
const originalEmitWarning = process.emitWarning.bind(process);
process.emitWarning = function patchedEmitWarning(warning, ...args) {
  const message = typeof warning === 'string' ? warning : warning && warning.message ? warning.message : '';
  const typeArg = args[0];
  const type = typeof typeArg === 'string' ? typeArg : typeArg && typeArg.type ? typeArg.type : warning && warning.name ? warning.name : '';
  if (type === 'ExperimentalWarning' && /SQLite/i.test(message)) return;
  return originalEmitWarning(warning, ...args);
};
process.on('warning', (warning) => {
  if (warning && warning.name === 'ExperimentalWarning' && /SQLite/i.test(warning.message || '')) return;
});

import('../dist/src/cli/index.js')
  .then((mod) => mod.runCli(process.argv))
  .catch((err) => {
    console.error('ProofHound failed to start:', err && err.stack ? err.stack : String(err));
    process.exitCode = 1;
  });
