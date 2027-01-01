// Stops a deploy that the site's own security headers would break.
//
// The Content-Security-Policy is set in CloudFront, in the response headers policy
// "apex-offensive-landing-site-security-headers". It allows the page's inline scripts by
// fingerprint and names the only address that scripts may send data to. If one of these
// changes in the page first, browsers block it and the contact form goes quiet. So the new
// value goes into the policy first, and then the page can be pushed.
//
// Usage: node check-csp.mjs [folder] [url]
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const [folder = 'site', url = 'https://apexoffensive.net/'] = process.argv.slice(2);

const response = await fetch(url, { method: 'HEAD' }).catch((error) => {
  console.error(`Could not reach ${url} to read its Content-Security-Policy: ${error.cause?.code ?? error.message}`);
  process.exit(1);
});
const csp = response.headers.get('content-security-policy');
if (!csp) {
  console.log(`${url} sends no Content-Security-Policy, so there is nothing to compare.`);
  process.exit(0);
}

const allowed = {};
for (const part of csp.split(';')) {
  const [name, ...values] = part.trim().split(/\s+/);
  if (name) allowed[name] = values;
}
const allows = (directive, value) => (allowed[directive] ?? allowed['default-src'] ?? []).includes(value);

const page = readFileSync(join(folder, 'index.html'), 'utf8');
const code = [];
const problems = [];

for (const match of page.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
  const [, attributes, body] = match;
  const line = page.slice(0, match.index).split('\n').length;
  const type = attributes.match(/\btype=["']?([^"'\s>]+)/i)?.[1];
  if (type && !/^(module|text\/javascript|application\/javascript)$/i.test(type)) continue; // data, never run

  const src = attributes.match(/\bsrc=["']?([^"'\s>]+)/i)?.[1];
  if (src) {
    const { origin } = new URL(src, url);
    const source = origin === new URL(url).origin ? "'self'" : origin;
    if (!allows('script-src', source)) problems.push(`line ${line} loads ${src}: script-src needs ${source}`);
  } else {
    const hash = `'sha256-${createHash('sha256').update(body).digest('base64')}'`;
    if (!allows('script-src', hash)) problems.push(`line ${line} has a new or changed inline script: script-src needs ${hash}`);
    code.push(body);
  }
}

// Every address that the scripts name in quotes has to be one they may send data to.
for (const name of readdirSync(folder)) if (name.endsWith('.js')) code.push(readFileSync(join(folder, name), 'utf8'));
const origins = new Set(code.join('\n').match(/(?<=["'`])https?:\/\/[^\s"'`/]+/g));
for (const origin of origins) if (!allows('connect-src', origin)) problems.push(`a script names ${origin}: connect-src needs it`);

if (problems.length) {
  console.error(`The Content-Security-Policy on ${url} would block this page:`);
  for (const problem of problems) console.error(`  - ${problem}`);
  console.error('The contact form could stop working, so nothing is deployed.');
  console.error('Update the response headers policy in CloudFront first, then run this build again.');
  process.exit(1);
}
console.log(`The Content-Security-Policy on ${url} allows everything that the page runs.`);
