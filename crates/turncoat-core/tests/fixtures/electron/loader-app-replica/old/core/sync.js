const fs = require('fs');
const path = require('path');

exports.start = function start(dir) {
  fs.mkdirSync(path.join(dir, 'vault'), { recursive: true });
};
