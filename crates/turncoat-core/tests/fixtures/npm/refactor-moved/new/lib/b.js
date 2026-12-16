// moved from lib/a.js
const https = require('https');

module.exports = function get(u, cb) {
  return https.get(u, cb);
};
