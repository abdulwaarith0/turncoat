const { app } = require('electron');
const path = require('path');
const fs = require('fs');

// Prefer an updated core in the user's data folder, else the one shipped beside this archive.
const updated = path.join(app.getPath('userData'), 'core.asar');
const core = fs.existsSync(updated) ? updated : path.join(process.resourcesPath, 'core.asar');
require(path.join(core, 'main.js'));
