// Turns the probe results into GitHub issues (.github/workflows/uptime.yml).
// Each kind of problem has one open issue at a time, which closes by itself
// when the problem is over.

// Backups run every hour; two missed runs can be a hiccup, three are not.
const MAX_BACKUP_AGE_HOURS = 3;

// The outcome from all probes: the first one, then the confirming ones.
function decide(probes, now = Date.now()) {
  const ran = probes.filter((p) => p.state);
  const first = ran[0];
  let down = null;
  if (!first) {
    down = null; // No probe ran at all: nothing is known.
  } else if (first.state === 'down') {
    down = first.failures;
  } else if (first.state === 'unreachable') {
    // No connection from one place can be the network in between. Another
    // place that gets through proves the service is up.
    if (!ran.some((p) => p.state === 'up')) {
      down = (ran.find((p) => p.state === 'down') || first).failures;
    }
  }
  const reported = ran.map((p) => p.lastBackup).find(Boolean);
  let backup = null; // null: not known (server unreachable or too old to say)
  if (reported === 'never') {
    backup = { late: true, text: 'The server has no record of a good backup.' };
  } else if (reported) {
    const at = Number(reported) * 1000;
    const hours = (now - at) / 3.6e6;
    backup = {
      late: hours > MAX_BACKUP_AGE_HOURS,
      text: `The last good backup was ${hours.toFixed(1)} hours ago (${new Date(at).toISOString()}).`,
    };
  }
  return { known: Boolean(first), down, backup };
}

async function report({ github, context, core, probes }) {
  const { known, down, backup } = decide(probes);
  const { owner, repo } = context.repo;
  const run = `${context.serverUrl}/${owner}/${repo}/actions/runs/${context.runId}`;
  const stamp = `${new Date().toISOString()} ([run](${run}))`;

  async function track({ label, title, problem, body, recovered }) {
    const open = await github.rest.issues.listForRepo({
      owner, repo, state: 'open', labels: label, per_page: 1,
    });
    const issue = open.data[0];
    if (problem && !issue) {
      await github.rest.issues.create({ owner, repo, labels: [label], title, body });
    } else if (!problem && issue) {
      await github.rest.issues.createComment({
        owner, repo, issue_number: issue.number, body: recovered,
      });
      await github.rest.issues.update({ owner, repo, issue_number: issue.number, state: 'closed' });
    }
  }

  const problems = [];
  if (!known) problems.push('The uptime check itself did not run.');
  if (known) {
    await track({
      label: 'outage',
      title: 'Amanfold is down',
      problem: down !== null,
      body: `The uptime check could not reach Amanfold:\n${down}\n\nChecked at ${stamp}.\n\nThis issue closes by itself when everything answers again.`,
      recovered: `Back up at ${stamp}.`,
    });
    if (down !== null) problems.push(down);
  }
  if (backup) {
    await track({
      label: 'backup',
      title: 'Amanfold backups have stopped',
      problem: backup.late,
      body: `${backup.text} Backups should run every hour.\n\nThe reason is in the backup log: on the server, in \`/opt/amanfold/deploy\`, run \`docker compose logs --tail 50 backup\` and read the lines above \`backup: FAILED\`.\n\nChecked at ${stamp}.\n\nThis issue closes by itself after the next good backup.`,
      recovered: `Backups are working again. ${backup.text} Checked at ${stamp}.`,
    });
    if (backup.late) problems.push(backup.text);
  }
  if (problems.length) core.setFailed(problems.join('\n'));
  else core.info('All good.');
}

module.exports = { decide, report };
