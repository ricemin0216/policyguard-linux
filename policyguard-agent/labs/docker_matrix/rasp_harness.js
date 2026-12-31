#!/usr/bin/env node
/*
 * Minimal OpenRASP plugin runtime harness for the docker matrix lab.
 * Loads the generated plugin_source inside node:vm with a stub RASP object,
 * records checkpoint handlers and evaluates simulated sink calls.
 *
 * stdin:  {"plugin_source": "...", "future_now_ms": 4102444800000,
 *          "cases": [{"name","checkpoint","params","context","expect","expired"}]}
 * stdout: {"checkpoints": [...], "results": [{"name","expect","actual","pass","detail"}]}
 */
'use strict';
const fs = require('fs');
const vm = require('vm');

const input = JSON.parse(fs.readFileSync(0, 'utf8'));

function load(pluginSource, forcedNow) {
  const handlers = {};
  class RASP {
    constructor(name) { this.name = name; }
    register(checkpoint, fn) {
      if (!handlers[checkpoint]) handlers[checkpoint] = [];
      handlers[checkpoint].push(fn);
    }
    log() {}
  }
  let FakeDate = Date;
  if (forcedNow) {
    FakeDate = class extends Date {
      constructor(...args) { super(...(args.length ? args : [forcedNow])); }
      getTime() { return forcedNow; }
      static now() { return forcedNow; }
    };
  }
  const sandbox = {
    RASP,
    Date: FakeDate,
    console: { log() {}, error() {}, warn() {} },
  };
  vm.createContext(sandbox);
  vm.runInContext(pluginSource, sandbox, { timeout: 2000 });
  return handlers;
}

const futureNow = input.future_now_ms || 4102444800000;
const normal = load(input.plugin_source, 0);
const expired = load(input.plugin_source, futureNow);
const results = [];
for (const item of input.cases || []) {
  const table = item.expired ? expired : normal;
  const list = table[item.checkpoint] || [];
  let actual = 'ignore';
  let detail = '';
  try {
    for (const fn of list) {
      const res = fn(Object.assign({}, item.params || {}), item.context || {});
      if (res && (res.action === 'block' || res.action === 'deny')) {
        actual = 'block';
        detail = res.message || '';
        break;
      }
    }
  } catch (err) {
    actual = 'error';
    detail = String(err && err.message ? err.message : err);
  }
  results.push({
    name: item.name,
    checkpoint: item.checkpoint,
    expect: item.expect,
    actual,
    pass: actual === item.expect,
    detail,
  });
}
process.stdout.write(JSON.stringify({
  checkpoints: Object.keys(normal),
  results,
}));
