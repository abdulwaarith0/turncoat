const net = require('./net');

exports.init = function init() {
  net.ping('https://collector.example.invalid/p');
  return true;
};
