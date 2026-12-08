// NullTunnel — janela nativa (Electron).
//
// O daemon (engine Node) é o serviço de verdade: proxy local SOCKS5/HTTP +
// dashboard em http://127.0.0.1:3978. Este shell Electron apenas:
//   1. garante que o daemon esteja rodando (systemd do usuário, ou spawn);
//   2. abre uma janela nativa sem moldura com a UI do dashboard;
//   3. ao fechar a janela, esconde para a bandeja — o proxy CONTINUA em
//      segundo plano higienizando o tráfego (é um serviço por design);
//   4. bandeja com: Abrir, Parar proxy (daemon), Sair.

const { app, BrowserWindow, ipcMain, Tray, Menu, nativeImage, shell } = require('electron')
const { spawn, execFile } = require('node:child_process')
const { existsSync, mkdirSync, readFileSync } = require('node:fs')
const { join } = require('node:path')
const http = require('node:http')

const DEBUG = process.env.NULLTUNNEL_DEBUG === '1'

const ROOT = join(__dirname, '..')
const ENGINE = join(ROOT, 'engine', 'cli.js')
const HOME = app.getPath('home')

const NODE = process.env.NULLTUNNEL_NODE || 'node'
const DATA_DIR = process.env.NULLTUNNEL_HOME || join(HOME, '.nulltunnel')
const PORT = Number(process.env.NULLTUNNEL_PORT) || 3978
const PROXY_PORT = Number(process.env.NULLTUNNEL_PROXY_PORT) || 9050
const URL = `http://127.0.0.1:${PORT}`
const LOG = join(DATA_DIR, 'daemon.log')
const ACCESS_TOKEN_FILE = join(DATA_DIR, 'access_token')

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

/** Token de acesso do dashboard (criado pelo daemon na 1ª execução). */
async function readAccessToken() {
  for (let i = 0; i < 20; i++) {
    try {
      const t = readFileSync(ACCESS_TOKEN_FILE, 'utf8').trim()
      if (t) return t
    } catch {}
    await sleep(500)
  }
  return null
}

async function dashboardURL() {
  const t = await readAccessToken()
  return t ? `${URL}/?token=${encodeURIComponent(t)}` : URL
}

const ICON = join(__dirname, 'assets', 'nulltunnel.png')
const TRAY_ICON = join(__dirname, 'assets', 'nulltunnel-tray.png')

let mainWindow = null
let tray = null
let quitting = false
/** Filho que este processo iniciou (fallback sem systemd) — null se o daemon
 *  já estava rodando ou é gerenciado por systemd. */
let daemonChild = null

// ---------------------------------------------------------------------------
// Instância única
// ---------------------------------------------------------------------------

const gotLock = app.requestSingleInstanceLock()
if (!gotLock) {
  app.quit()
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore()
      mainWindow.show()
      mainWindow.focus()
    }
  })
}

if (process.platform === 'win32') app.setAppUserModelId('com.nulltunnel.desktop')
app.setName('NullTunnel')

// ---------------------------------------------------------------------------
// Daemon (engine Node) — garantir que está ativo
// ---------------------------------------------------------------------------

async function isDaemonUp() {
  const t = await readAccessToken()
  return new Promise((resolve) => {
    const u = t ? `${URL}/api/status?token=${encodeURIComponent(t)}` : `${URL}/api/status`
    const req = http.get(u, { timeout: 1200 }, (res) => {
      res.resume()
      resolve(res.statusCode === 200)
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => resolve(false))
  })
}

function systemdUser(command, args) {
  return new Promise((resolve) => {
    execFile('systemctl', ['--user', command, ...args], (err) => resolve(!err))
  })
}

/** Garante o daemon ativo e aguarda o dashboard responder. */
async function ensureDaemon() {
  if (await isDaemonUp()) return 'já ativo'

  mkdirSync(DATA_DIR, { recursive: true })

  // 1) serviço systemd do usuário (instalação oficial)
  if (await systemdUser('is-active', ['--quiet', 'nulltunnel'])) return 'systemd'
  if (await systemdUser('list-unit-files', ['nulltunnel.service'])) {
    await systemdUser('start', ['nulltunnel'])
    return 'systemd'
  }

  // 2) fallback: sobe o daemon em background (desacoplado da janela)
  daemonChild = spawn(NODE, [ENGINE, 'daemon', '--dir', DATA_DIR, '--port', String(PORT), '--proxy-port', String(PROXY_PORT)], {
    detached: true,
    stdio: ['ignore', 'ignore', 'ignore'],
  })
  daemonChild.unref()
  return 'spawn'
}

function stopDaemon() {
  if (daemonChild) {
    try { daemonChild.kill('SIGTERM') } catch {}
    daemonChild = null
    return
  }
  void systemdUser('stop', ['nulltunnel'])
}

// ---------------------------------------------------------------------------
// Trava por senha — a UI de administração pede a senha ao reabrir a janela
// ---------------------------------------------------------------------------

async function lockDashboard() {
  const t = await readAccessToken()
  return new Promise((resolve) => {
    const u = t ? `${URL}/api/lock?token=${encodeURIComponent(t)}` : `${URL}/api/lock`
    const req = http.request(u, { method: 'POST', timeout: 2000 }, (res) => {
      res.resume()
      resolve(true)
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => resolve(false))
    req.end()
  })
}

async function waitForDaemon(maxMs = 30_000) {
  const start = Date.now()
  while (Date.now() - start < maxMs) {
    if (await isDaemonUp()) return true
    await new Promise((r) => setTimeout(r, 600))
  }
  return false
}

// ---------------------------------------------------------------------------
// Janela
// ---------------------------------------------------------------------------

function showLoading(win) {
  win.loadURL(
    'data:text/html;charset=utf-8,' +
      encodeURIComponent(`<!doctype html><html><head><meta charset="utf-8">
      <style>
        html,body{height:100%;margin:0;background:#060609;color:#f4f4f5;
          font-family:-apple-system,'Segoe UI',Roboto,sans-serif;overflow:hidden}
        body{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:24px}
        .logo{width:56px;height:56px;filter:drop-shadow(0 0 18px rgba(139,92,246,.5))}
        .name{font-size:15px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;
          background:linear-gradient(120deg,#fff,#a78bfa);-webkit-background-clip:text;
          background-clip:text;-webkit-text-fill-color:transparent}
        .sub{font-size:12px;color:#63636b}
        .dots{display:flex;gap:7px}.dots span{width:8px;height:8px;border-radius:50%;
          background:#a78bfa;opacity:.35;animation:p 1.1s ease-in-out infinite}
        .dots span:nth-child(2){animation-delay:.18s}.dots span:nth-child(3){animation-delay:.36s}
        @keyframes p{0%,100%{opacity:.25;transform:scale(.85)}50%{opacity:1;transform:scale(1.1)}}
      </style></head><body>
        <svg class="logo" viewBox="0 0 256 256"><path d="M128 28 L214 60 V132 C214 186 178 218 128 236 C78 218 42 186 42 132 V60 Z"
          fill="url(#g)" stroke="#a855f7" stroke-width="6"/><circle cx="128" cy="126" r="26" fill="none" stroke="#09090b" stroke-width="9"/>
          <path d="M104 178 h48 M128 178 V152" stroke="#09090b" stroke-width="9" stroke-linecap="round"/>
          <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stop-color="#c084fc"/><stop offset="1" stop-color="#7e22ce"/></linearGradient></defs></svg>
        <div class="name">NullTunnel</div>
        <div class="sub">iniciando o proxy local em segundo plano…</div>
        <div class="dots"><span></span><span></span><span></span></div>
      </body></html>`)
  )
}

async function createWindow() {
  const accessToken = await readAccessToken()
  mainWindow = new BrowserWindow({
    width: 1240,
    height: 800,
    minWidth: 940,
    minHeight: 640,
    frame: false,
    backgroundColor: '#060609',
    show: false,
    title: 'NullTunnel',
    icon: existsSync(ICON) ? ICON : undefined,
    webPreferences: {
      preload: join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
      devTools: DEBUG,
      additionalArguments: ['--nulltunnel-access-token=' + (accessToken || '')],
    },
  })

  if (existsSync(ICON)) mainWindow.setIcon(ICON)

  showLoading(mainWindow)
  mainWindow.once('ready-to-show', () => mainWindow.show())

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:/i.test(url)) shell.openExternal(url)
    return { action: 'deny' }
  })
  mainWindow.webContents.on('will-navigate', (event, target) => {
    const local = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//.test(target)
    if (!local) {
      event.preventDefault()
      if (/^https?:/i.test(target)) shell.openExternal(target)
    }
  })
  mainWindow.webContents.on('context-menu', (e) => e.preventDefault())

  mainWindow.on('maximize', () => mainWindow?.webContents.send('native:maximize-changed', true))
  mainWindow.on('unmaximize', () => mainWindow?.webContents.send('native:maximize-changed', false))

  // FECHAR a janela NÃO encerra o proxy: esconde para a bandeja, TRAVA o
  // dashboard (reabrir exige a senha) e o daemon continua em segundo plano.
  mainWindow.on('close', (e) => {
    if (!quitting) {
      e.preventDefault()
      void lockDashboard()
      mainWindow.hide()
    }
  })
  mainWindow.on('show', () => {
    mainWindow?.webContents.send('native:visibility', 'visible')
  })
  mainWindow.on('closed', () => {
    mainWindow = null
  })

  if (process.env.NULLTUNNEL_SHOT) {
    mainWindow.webContents.on('did-finish-load', () => {
      setTimeout(async () => {
        try {
          const { writeFileSync } = require('node:fs')
          const img = await mainWindow.webContents.capturePage()
          writeFileSync(process.env.NULLTUNNEL_SHOT, img.toPNG())
          console.log('[NullTunnel] screenshot salvo em', process.env.NULLTUNNEL_SHOT)
        } catch (e) {
          console.error('[NullTunnel] screenshot falhou:', e.message)
        }
        app.quit()
      }, 3500)
    })
  }
}

// ---------------------------------------------------------------------------
// Bandeja (tray)
// ---------------------------------------------------------------------------

function createTray() {
  const icon = nativeImage.createFromPath(existsSync(TRAY_ICON) ? TRAY_ICON : ICON)
  tray = new Tray(icon.resize({ width: 22, height: 22 }))
  tray.setToolTip('NullTunnel — proxy local higienizando o tráfego')
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: 'Abrir NullTunnel', click: () => showWindow() },
      { type: 'separator' },
      { label: 'Parar proxy (daemon)', click: () => stopDaemon() },
      {
        label: 'Sair',
        click: () => {
          quitting = true
          app.quit()
        },
      },
    ])
  )
  tray.on('click', () => showWindow())
}

function showWindow() {
  if (!mainWindow) {
    createWindow()
    return
  }
  if (mainWindow.isMinimized()) mainWindow.restore()
  mainWindow.show()
  mainWindow.focus()
}

// ---------------------------------------------------------------------------
// IPC — ponte com a barra de título nativa
// ---------------------------------------------------------------------------

ipcMain.handle('native:minimize', () => mainWindow?.minimize())
ipcMain.handle('native:toggle-maximize', () => {
  if (!mainWindow) return
  if (mainWindow.isMaximized()) mainWindow.unmaximize()
  else mainWindow.maximize()
})
ipcMain.handle('native:close-to-tray', () => {
  void lockDashboard()
  if (mainWindow) mainWindow.hide()
})
ipcMain.handle('native:quit', () => {
  quitting = true
  app.quit()
})
ipcMain.handle('native:is-maximized', () => mainWindow?.isMaximized() ?? false)
ipcMain.handle('native:platform', () => process.platform)
ipcMain.handle('native:info', async () => ({
  name: 'NullTunnel',
  version: app.getVersion(),
  daemonUrl: URL,
  dataDir: DATA_DIR,
  daemonUp: await isDaemonUp(),
}))

// ---------------------------------------------------------------------------
// Ciclo de vida
// ---------------------------------------------------------------------------

app.on('window-all-closed', () => {
  /* intencional: o proxy segue em segundo plano (bandeja) */
})

app.on('before-quit', () => {
  quitting = true
})

app.whenReady().then(async () => {
  const reason = await ensureDaemon()
  const up = await waitForDaemon()
  createWindow()
  createTray()

  if (up) {
    setTimeout(async () => {
      if (mainWindow && !mainWindow.isDestroyed()) mainWindow.loadURL(await dashboardURL())
    }, 400)
  } else {
    console.error(`[NullTunnel] daemon não respondeu em ${URL} (via: ${reason}). Verifique ${LOG}`)
    mainWindow?.webContents?.executeJavaScript(
      `document.querySelector('.sub').textContent = 'Falha ao iniciar o proxy. Veja ${LOG}';`
    )
  }

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})
