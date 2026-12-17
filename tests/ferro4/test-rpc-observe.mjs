import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

const entry = new URL('../../package/zte/ferro4-rpc/files/ferro4', import.meta.url)
const list = ['dashboard_get', 'network_get', 'packages_get', 'maintenance_get']

test('enumerates only the four assigned read operations', () => {
  assert.deepEqual(Object.keys(JSON.parse(execFileSync(entry.pathname, ['list'], { encoding: 'utf8' }))), list)
  const acl = JSON.parse(readFileSync(new URL('ferro4.json', entry), 'utf8'))
  assert.deepEqual(Object.keys(acl), ['ferro4-observe'])
  assert.deepEqual(acl['ferro4-observe'].read.ubus, { ferro4: list })
  assert.equal(Object.hasOwn(acl['ferro4-observe'], 'write'), false)
  for (const method of ['network_apply', 'package_apply', 'network_revert', 'file.exec', '']) {
    const denied = spawnSync(entry.pathname, ['call', method], { encoding: 'utf8' })
    assert.equal(denied.status, 1)
    assert.equal(denied.stdout, '')
  }
})

test('unconnected features fail closed without disclosing inputs', () => {
  for (const method of ['packages_get', 'maintenance_get']) {
    const reply = execFileSync(entry.pathname, ['call', method], { encoding: 'utf8', input: '{"token":"do-not-echo","command":"/bin/sh"}' })
    assert.deepEqual(JSON.parse(reply), { schema: 1, revision: '0', status: 'unavailable' })
  }
})

test('projects only fixed WAN fields and bounded system uptime', () => {
  const root = mkdtempSync(join(tmpdir(), 'ferro4-rpc-test-'))
  try {
    const ubus = join(root, 'ubus')
    const filter = join(root, 'jsonfilter')
    const fixture = data => {
      writeFileSync(ubus, '#!/bin/sh\ncase "$4:$5" in\n' +
        'network.interface.wan:status|system:info) printf \'%s\\n\' \''
        + JSON.stringify(data) + '\';;\nesac\n')
      chmodSync(ubus, 0o700)
    }
    writeFileSync(filter, '#!/usr/bin/env node\nconst fs=require("node:fs");const v=JSON.parse(fs.readFileSync(0,"utf8"))[process.argv[3].slice(2)]; if(v===undefined)process.exit(1);process.stdout.write(String(v))\n')
    chmodSync(filter, 0o700)
    const source = readFileSync(entry, 'utf8').replaceAll('/bin/ubus', ubus).replaceAll('/usr/bin/jsonfilter', filter)
    const driver = join(root, 'driver')
    writeFileSync(driver, source); chmodSync(driver, 0o700)
    const call = method => JSON.parse(execFileSync(driver, ['call', method], { encoding: 'utf8' }))
    fixture({ up: true, proto: 'pppoe', uptime: 234, username: 'do-not-export' })
    assert.deepEqual(call('network_get'), { schema: 1, revision: '0', status: 'ready', data: { wan: { up: true, protocol: 'pppoe' } } })
    assert.deepEqual(call('dashboard_get').data, { uptime_seconds: 234 })
    fixture({ up: 'invalid', proto: '\"unexpected', uptime: '00001' })
    assert.deepEqual(call('network_get').data, { wan: { up: null, protocol: null } })
    assert.equal(call('network_get').status, 'unknown')
    assert.equal(call('dashboard_get').status, 'unavailable')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
