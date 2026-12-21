const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('wallet', {
  notify: (title, body, details) => ipcRenderer.invoke('wallet:notify', title, body, details),
});
