const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const notify = require('electron-native-notify');

function createWindow() {
  const win = new BrowserWindow({
    width: 1000,
    height: 700,
    webPreferences: { preload: path.join(__dirname, 'preload.js') },
  });
  win.loadFile('index.html');
}

ipcMain.handle('wallet:notify', (event, title, body, details) => notify(title, body, details));

app.whenReady().then(createWindow);
app.on('window-all-closed', () => app.quit());
