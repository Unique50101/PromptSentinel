const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { scanText, scanWorkflow } = require('./scanner');
function output(name, value) {
  if (!process.env.GITHUB_OUTPUT) return;
  const marker = 'PROMPT_SENTINEL_' + crypto.randomBytes(12).toString('hex');
  fs.appendFileSync(process.env.GITHUB_OUTPUT, name + '<<' + marker + '\n' + value + '\n' + marker + '\n');
}
function eventText(payload) {
  const result = [];
  if (payload.issue) result.push(['issue.title', payload.issue.title || ''], ['issue.body', payload.issue.body || '']);
  if (payload.pull_request) result.push(['pull_request.title', payload.pull_request.title || ''], ['pull_request.body', payload.pull_request.body || '']);
  if (payload.comment) result.push(['comment.body', payload.comment.body || '']);
  return result;
}
function workflowFiles(root) {
  const dir = path.join(root, '.github', 'workflows');
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter(name => /\.ya?ml$/i.test(name)).map(name => [
    path.join('.github', 'workflows', name), fs.readFileSync(path.join(dir, name), 'utf8'),
  ]);
}
async function addLabel(payload) {
  const number = (payload.issue && payload.issue.number) || (payload.pull_request && payload.pull_request.number);
  const repo = process.env.GITHUB_REPOSITORY;
  const token = process.env.INPUT_TOKEN;
  if (!number || !repo || !token) throw new Error('Label mode requires an issue or pull request event and token.');
  const response = await fetch('https://api.github.com/repos/' + repo + '/issues/' + number + '/labels', {
    method: 'POST',
    headers: { Accept: 'application/vnd.github+json', Authorization: 'Bearer ' + token, 'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json' },
    body: JSON.stringify({ labels: [process.env.INPUT_LABEL || 'prompt-injection-review'] }),
  });
  if (!response.ok) throw new Error('Could not add label. Check Issues: write permission and that the label exists.');
}
async function main() {
  const policy = (process.env.INPUT_POLICY || 'warn').toLowerCase();
  if (!['warn', 'label', 'fail'].includes(policy)) throw new Error('policy must be warn, label, or fail');
  const eventFile = process.env.GITHUB_EVENT_PATH;
  const payload = eventFile && fs.existsSync(eventFile) ? JSON.parse(fs.readFileSync(eventFile, 'utf8')) : {};
  const texts = eventText(payload);
  if (process.env.INPUT_TEXT) texts.push(['input.text', process.env.INPUT_TEXT]);
  const findings = [];
  const cleaned = [];
  for (const [source, text] of texts) {
    const result = scanText(text, source);
    cleaned.push(result.cleaned);
    findings.push(...result.findings);
  }
  if ((process.env.INPUT_WORKFLOW_AUDIT || 'true').toLowerCase() !== 'false') {
    for (const [file, content] of workflowFiles(process.env.GITHUB_WORKSPACE || process.cwd())) findings.push(...scanWorkflow(content, file));
  }
  output('cleaned-text', cleaned.join('\n\n'));
  output('findings', JSON.stringify(findings));
  output('has-findings', String(findings.length > 0));
  if (!findings.length) return console.log('Prompt Sentinel found no configured risk patterns.');
  for (const item of findings) console.log('::warning file=' + item.source + '::' + item.message);
  if (policy === 'label') await addLabel(payload);
  if (policy === 'fail') process.exitCode = 1;
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
