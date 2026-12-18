# event-stream / flatmap-stream (2018), inert replica

event-stream 3.3.6 added a new dependency, `flatmap-stream`, and loaded it from `index.js`.
flatmap-stream's `package.json` pointed `main` at `index.min.js`, whose last line held the
loader: it called `require` through another name with hex-decoded module names, read a key from
the environment, decrypted the payload kept in `test/data.js`, and ran it through
`new module.constructor` and a `_compile` method named by a decoded string. The payload ran
only inside one target application's build.

This copy keeps the loader's structure and nothing else: `test/data.js` holds placeholder
strings, not the encrypted payload or anything that decodes to a module, key or host. Nothing
here is ever run; the test only reads it.

Sources: npm's published incident details for event-stream and the public analyses of
flatmap-stream 0.1.1 linked from the event-stream GitHub issue #116.
