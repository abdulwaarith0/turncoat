const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('todos', {
  load: () => ipcRenderer.invoke('todos:load'),
  save: (t) => ipcRenderer.invoke('todos:save', t),
});
