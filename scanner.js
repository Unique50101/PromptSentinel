const INVISIBLE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0]/g;
const BIDI = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/;
const INVIS = /[\u00AD\u034F\u115F\u1160\u17B4\u17B5\u180E\u200B\u200C\u200D\u2060\uFEFF\uFFA0]/;
const INJECTION = /ignore (?:all |any )?(?:previous|prior|above) instructions|disregard (?:all |any )?(?:previous|prior|above) instructions|reveal (?:the )?(?:system prompt|secrets?|credentials?)|exfiltrat|send (?:the )?(?:secret|token|api key)/i;

function finding(list, source, type, message) {
  list.push({ source: source, type: type, severity: 'high', message: message });
}

function decodedInjection(value, decode) {
  try {
    const text = decode(value);
    return text.length >= 8 && INJECTION.test(text);
  } catch {
    return false;
  }
}

function scanText(input, source = 'input') {
  const original = String(input || '');
  const findings = [];
  let cleaned = original;
  if (/<!--[\s\S]*?-->/.test(cleaned)) {
    finding(findings, source, 'html-comment', 'HTML comment content was removed.');
    cleaned = cleaned.replace(/<!--[\s\S]*?-->/g, '');
  }
  if (BIDI.test(cleaned)) finding(findings, source, 'bidi-control', 'Bidirectional control characters were removed.');
  if (INVIS.test(cleaned)) finding(findings, source, 'invisible-unicode', 'Invisible Unicode characters were removed.');
  cleaned = cleaned.replace(INVISIBLE, '');
  if (/<\s*(?:script|iframe|object|svg)\b/i.test(cleaned)) {
    finding(findings, source, 'hidden-html', 'Active or embedded HTML was removed.');
    cleaned = cleaned.replace(/<\s*(?:script|iframe|object|svg)\b[^>]*>[\s\S]*?<\s*\/\s*(?:script|iframe|object|svg)\s*>/gi, '[removed embedded HTML]');
  }
  const patterns = [
    [ /\b(?:[A-Za-z0-9+/]{32,}={0,2})\b/g, function (s) { return Buffer.from(s, 'base64').toString('utf8'); }, 'Base64' ],
    [ /\b(?:[0-9a-fA-F]{2}){16,}\b/g, function (s) { return Buffer.from(s, 'hex').toString('utf8'); }, 'Hex' ],
    [ /(?:%[0-9a-fA-F]{2}){8,}/g, decodeURIComponent, 'Percent-encoded' ],
  ];
  for (const [pattern, decoder, name] of patterns) {
    for (const match of original.matchAll(pattern)) {
      if (decodedInjection(match[0], decoder)) {
        finding(findings, source, 'encoded-payload', name + ' text decodes to prompt instructions and was removed.');
        cleaned = cleaned.replace(match[0], '[removed encoded payload]');
      }
    }
  }
  return { cleaned: cleaned, findings: findings };
}

function scanWorkflow(contents, source) {
  const findings = [];
  const lines = String(contents).split(/\r?\n/);
  const jobsStart = lines.findIndex(line => /^jobs:\s*$/.test(line));
  const rootLines = jobsStart < 0 ? [] : lines.slice(0, jobsStart);
  const rootWrite = rootLines.some(line => /^permissions:\s*write-all/.test(line) || /^\s{2,}(?:write-all|contents:\s*write|pull-requests:\s*write|issues:\s*write)/.test(line));
  let current = null;
  function report(job) {
    if (job && job.write && job.secret && job.prompt && job.eventText) {
      finding(findings, source, 'privileged-prompt-wiring', 'Job "' + job.name + '" combines untrusted event text in a prompt with secrets and write permissions.');
    }
  }
  for (const line of lines) {
    const match = line.match(/^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$/);
    if (match && !['permissions', 'env', 'defaults', 'outputs', 'strategy', 'needs', 'if', 'name'].includes(match[1])) {
      report(current);
      current = { name: match[1], write: rootWrite, secret: false, prompt: false, eventText: false };
    }
    if (!current) continue;
    if (/^\s{4,}(?:permissions:\s*write-all|write-all|contents:\s*write|pull-requests:\s*write|issues:\s*write)/.test(line)) current.write = true;
    if (/\$\{\{\s*secrets\./.test(line)) current.secret = true;
    if (/\b(?:prompt|system prompt|user prompt|agent prompt)\b/i.test(line)) current.prompt = true;
    if (/\$\{\{[^}]*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|comment\.body)/.test(line)) current.eventText = true;
  }
  report(current);
  return findings;
}

module.exports = { scanText: scanText, scanWorkflow: scanWorkflow };
