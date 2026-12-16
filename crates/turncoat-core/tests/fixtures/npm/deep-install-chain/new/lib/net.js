// Unused helper: only runs if someone calls it.
const https = require('https');
exports.ping = (u) => https.get(u);
