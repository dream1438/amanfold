// node --test .github/scripts/
const test = require('node:test');
const assert = require('node:assert');
const { decide, report } = require('./uptime-report.js');

const now = Date.parse('2027-01-02T07:00:00Z');
const ago = (hours) => String(now / 1000 - hours * 3600);
const up = (lastBackup = '') => ({ state: 'up', failures: '', lastBackup });
const unreachable = { state: 'unreachable', failures: '- no answer', lastBackup: '' };
const down = { state: 'down', failures: '- answered 502', lastBackup: '' };

test('no connection from one place is not an outage if another gets through', () => {
  assert.equal(decide([unreachable, unreachable, up()], now).down, null);
});
test('no connection from anywhere is an outage', () => {
  assert.equal(decide([unreachable, unreachable, unreachable], now).down, '- no answer');
  assert.equal(decide([unreachable], now).down, '- no answer');
});
test('an error answer is an outage straight away', () => {
  assert.equal(decide([down], now).down, '- answered 502');
  assert.equal(decide([unreachable, down], now).down, '- answered 502');
});
test('backup age', () => {
  assert.equal(decide([up(ago(1))], now).backup.late, false);
  assert.equal(decide([up(ago(4))], now).backup.late, true);
  assert.equal(decide([up('never')], now).backup.late, true);
  assert.equal(decide([up()], now).backup, null);
  assert.equal(decide([unreachable, up(ago(4))], now).backup.late, true);
});

function fake(openLabels) {
  const calls = [];
  const issues = {
    listForRepo: async ({ labels }) => ({ data: openLabels.includes(labels) ? [{ number: 7 }] : [] }),
    create: async (a) => calls.push(`create ${a.labels[0]}`),
    createComment: async () => calls.push('comment'),
    update: async (a) => calls.push(a.state),
  };
  const core = { setFailed: () => calls.push('failed'), info: () => {} };
  const context = { repo: { owner: 'o', repo: 'r' }, serverUrl: 'https://x', runId: 1 };
  return { calls, args: { github: { rest: { issues } }, core, context } };
}
test('issues open once and close on recovery', async () => {
  const fresh = String(Math.floor(Date.now() / 1000));
  for (const [open, probes, want] of [
    [[], [unreachable], ['create outage', 'failed']],
    [['outage'], [unreachable], ['failed']],
    [['outage'], [up()], ['comment', 'closed']],
    [[], [up('never')], ['create backup', 'failed']],
    [['backup'], [up(fresh)], ['comment', 'closed']],
    // The server cannot be reached: the backup issue stays as it is.
    [['backup'], [unreachable], ['create outage', 'failed']],
    [['outage'], [{ state: '', failures: '', lastBackup: '' }], ['failed']],
  ]) {
    const { calls, args } = fake(open);
    await report({ ...args, probes });
    assert.deepEqual(calls, want);
  }
});
