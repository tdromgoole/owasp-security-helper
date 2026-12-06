const { parentPort } = require('node:worker_threads');
parentPort.on('message', ({ id, input }) => {
  if (input.text === 'hang') { while (true) { /* intentional runaway analysis, confined to this test worker */ } }
  if (input.text === 'crash') { process.exit(7); }
  if (input.text === 'error') { parentPort.postMessage({ id, error: 'Fixture analysis failed' }); return; }
  if (input.text === 'malformed') { parentPort.postMessage({ id, findings: 'invalid', bytes: -1 }); return; }
  const reply = () => {
    const findings = [{ ruleId: 'FIXTURE', filePath: input.filePath, line: 0, startChar: 0, endChar: 1,
      matchedText: input.text === 'big' ? 'x'.repeat(3 * 1024 * 1024) : input.text,
      reviewedSource: input.settings.ignoredRules.join(',') }];
    parentPort.postMessage({ id, findings, bytes: Buffer.byteLength(JSON.stringify(findings)) });
  };
  if (input.text.startsWith('delay:')) { setTimeout(reply, Number(input.text.slice(6))); }
  else { reply(); }
});
