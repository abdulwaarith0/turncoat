const { app, BrowserWindow } = require('electron');
const path = require('path');
const sync = require('./sync');

app.whenReady().then(() => {
  const win = new BrowserWindow({ webPreferences: { preload: path.join(__dirname, 'preload.js') } });
  win.loadFile(path.join(__dirname, 'index.html'));
  sync.start(app.getPath('userData'));
});
