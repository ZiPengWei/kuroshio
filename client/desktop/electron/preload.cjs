const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("kuroshioDesktop", {
  invoke: (cmd, args) => ipcRenderer.invoke("kuroshio:invoke", cmd, args ?? {}),
  openExternal: (url) => ipcRenderer.invoke("kuroshio:open-external", url),
  consumePendingNav: () => ipcRenderer.invoke("kuroshio:consume-pending-nav"),
  onTrayEvent: (cb) => {
    if (typeof cb !== "function") return () => {};
    const handler = (_event, payload) => cb(payload);
    ipcRenderer.on("kuroshio:tray-event", handler);
    return () => ipcRenderer.removeListener("kuroshio:tray-event", handler);
  },
  platform: process.platform,
});
