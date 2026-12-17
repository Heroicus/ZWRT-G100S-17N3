// SPDX-License-Identifier: GPL-2.0-only
'use strict';
// Isolated, ephemeral browser profiles. DNS is disabled; the HTTPS test
// alone allows 127.0.0.1 and pins its single generated certificate key.
const { spawn } = require('node:child_process');
const chrome = process.env.FERRO_CHROME;

class BrowserPipe {
  constructor(profile, loopbackPin) {
    const proc = spawn(chrome, [
      '--headless', '--remote-debugging-pipe', '--user-data-dir=' + profile,
      '--disable-background-networking', '--disable-component-update', '--disable-extensions', '--disable-sync',
      '--no-first-run', '--no-default-browser-check', '--no-proxy-server', '--no-pings',
      ...(loopbackPin
        ? ['--host-resolver-rules=EXCLUDE 127.0.0.1,MAP * ~NOTFOUND', '--ignore-certificate-errors-spki-list=' + loopbackPin]
        : ['--host-resolver-rules=MAP * ~NOTFOUND']),
      'about:blank',
    ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
    this.proc = proc;
    this.sequence = 0;
    this.pending = new Map();
    this.onEvent = () => {};
    let data = '';
    proc.stdio[4].setEncoding('utf8').on('data', (part) => {
      data += part;
      for (let end = data.indexOf('\0'); end !== -1; end = data.indexOf('\0')) {
        const msg = JSON.parse(data.slice(0, end));
        data = data.slice(end + 1);
        if (!msg.id) this.onEvent(msg);
        const reply = this.pending.get(msg.id);
        if (reply) reply(msg);
      }
    });
    proc.stdio[3].on('error', (error) => { this.failure = error; });
    this.closed = new Promise((resolve) => {
      proc.once('error', (error) => { this.failure = error; resolve(); });
      proc.once('close', resolve);
    });
  }

  async send(method, params = {}, sessionId) {
    if (this.failure) throw this.failure;
    let timer;
    const id = ++this.sequence;
    try {
      return await new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new Error('Chrome service pipe timed out: ' + method)), 3500);
        this.pending.set(id, (msg) => msg.error ? reject(new Error(method + ': ' + msg.error.message)) : resolve(msg.result));
        this.proc.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
      });
    } finally {
      clearTimeout(timer);
      this.pending.delete(id);
    }
  }

  async dispose() {
    try { await this.send('Browser.close'); } catch {}
    if (this.proc.exitCode === null && this.proc.signalCode === null) this.proc.kill('SIGTERM');
    await this.closed;
  }
}

module.exports = { BrowserPipe };
