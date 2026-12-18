var Stream = require('stream').Stream
var es = exports

es.Stream = Stream

es.through = function (write, end) {
  var stream = new Stream()
  stream.writable = stream.readable = true
  stream.write = function (data) { write.call(stream, data); return true }
  stream.end = function () { if (end) end.call(stream) }
  return stream
}

es.flatmapSync = require('flatmap-stream')
