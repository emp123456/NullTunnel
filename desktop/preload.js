// Ponte mínima entre o renderer (dashboard local) e a janela nativa.
// Expõe apenas os controles da barra de título, o token de acesso e metadados
// — a UI fala com a API HTTP do próprio daemon.
const { contextBridge, ipcRenderer } = require('electron')

// token de acesso ao dashboard, injetado pelo main via additionalArguments
// (process.argv) — o renderer anexa a toda chamada HTTP para a API local;
// navegador sem o token recebe 403.
let accessToken = null
for (const arg of process.argv) {
  if (arg.startsWith('--nulltunnel-access-token=')) {
    accessToken = arg.slice('--nulltunnel-access-token='.length) || null
    break
  }
}

contextBridge.exposeInMainWorld('nulltunnelNative', {
  isNative: true,
  platform: process.platform,
  accessToken,
  minimize: () => ipcRenderer.invoke('native:minimize'),
  toggleMaximize: () => ipcRenderer.invoke('native:toggle-maximize'),
  closeToTray: () => ipcRenderer.invoke('native:close-to-tray'),
  quit: () => ipcRenderer.invoke('native:quit'),
  isMaximized: () => ipcRenderer.invoke('native:is-maximized'),
  onMaximizeChange: (cb) => {
    const handler = (_e, value) => cb(value)
    ipcRenderer.on('native:maximize-changed', handler)
    return () => ipcRenderer.removeListener('native:maximize-changed', handler)
  },
  info: () => ipcRenderer.invoke('native:info'),
  // aviso de visibilidade (reabrir a janela → renderer re-checa o lock)
  onVisibilityChange: (cb) => {
    const handler = (_e, state) => cb(state)
    ipcRenderer.on('native:visibility', handler)
    return () => ipcRenderer.removeListener('native:visibility', handler)
  },
})
