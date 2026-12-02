'use strict';
// Native product ABI via Node. Never print raw, derived or host-specific values.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const root = process.env.ARCHX_BINDINGS_ROOT || path.resolve(__dirname, '../..');
const {Core} = require(path.join(root, 'bindings/node'));
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'archx-native-binding-'));
process.env.LOCALAPPDATA = temp;
process.env.XDG_DATA_HOME = temp;
try {
  const core = new Core(process.env.ARCHX_NATIVE_LIB, {
    app_id: 'synthetic-native-bindings', pepper: 'synthetic-pepper',
    rate_limit: {capacity:1, refill_per_sec:0},
    match: {mode:'threshold', min_matches:1, signals:{ip:'required'}}
  });
  try {
    assert.equal(core.collect().platform, process.env.ARCHX_NATIVE_OS);
    assert.equal(core.capabilities().platform, process.env.ARCHX_NATIVE_OS);
    assert.equal(core.capabilities().signals.machine_id.status, 'unsupported');
    assert.equal(core.identify().device_hash.length, 64);
    const profile = core.profile('192.0.2.17');
    assert.equal(core.compare(profile, profile).result, 'match');
    assert.equal(core.check('synthetic').decision, 'allow');
    assert.equal(core.check('synthetic').decision, 'rate_limited');
    core.reset('synthetic');
    assert.equal(core.check('synthetic').decision, 'allow');
  } finally { core.close(); }
} finally { fs.rmSync(temp, {recursive:true, force:true}); }
console.log('native Node binding and ABI exercised; no host identifiers logged');
