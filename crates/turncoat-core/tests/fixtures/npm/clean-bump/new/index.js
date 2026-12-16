const path = require('path');

module.exports = function join(a, b) {
  // Normalize separators.
  return path.join(String(a), String(b));
};
