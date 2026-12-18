exports.ping = function () {
  return fetch('https://api.known.example/ping');
};

exports.sign = function (key, message) {
  return key.length + message.length;
};
