const { app, BrowserWindow, ipcMain } = require('electron');
const fs = require('fs');
const path = require('path');

const store = path.join(app.getPath('userData'), 'todos.json');

ipcMain.handle('todos:load', () => (fs.existsSync(store) ? JSON.parse(fs.readFileSync(store, 'utf8')) : []));
ipcMain.handle('todos:save', (event, todos) => fs.writeFileSync(store, JSON.stringify(todos)));

app.whenReady().then(() => {
  const win = new BrowserWindow({ webPreferences: { preload: path.join(__dirname, 'preload.js') } });
  win.loadFile('index.html');
});
