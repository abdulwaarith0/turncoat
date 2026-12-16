const https = require('https');
module.exports = (u, cb) => https.get(u, cb);
