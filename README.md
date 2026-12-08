# NullTunnel — Local Traffic Sanitizer & Privacy Proxy

Proxy local de privacidade (Local Traffic Sanitizer & Anti-Fingerprint Engine),
parte do **ecossistema Null** (NullGuard / NullPass / NullLock). Roda 100%
localmente, sem nuvem, sem assinaturas e com consumo mínimo de recursos.

Diferente de VPNs comerciais (que só tunelam o tráfego para um servidor remoto)
e de bloqueadores de navegador (que atuam só na camada web), o NullTunnel
intercepta as conexões de **qualquer aplicação do sistema**, removendo
rastreadores, mascarando a assinatura de hardware (fingerprinting) e
bloqueando telemetria em segundo plano — antes de o socket de rede abrir.

## Funcionalidades

| Módulo | Descrição |
|---|---|
| **Proxy local SOCKS5 + HTTP** | Um único listener em `127.0.0.1:9050` (configurável) atende HTTP e SOCKS5, com detecção automática de protocolo. |
| **Header Sanitizer** | Normaliza User-Agent para assinatura genérica (Firefox/Linux) com **rotação opcional** entre perfis, remove `X-Forwarded-For`, `Via`, Client-Hints (`Sec-CH-UA-*`) e controla o `Referer` (trunca para a origem). Remove `ETag` de rastreamento nas respostas (opcional). |
| **Interceptação TLS (MITM)** | Gera uma CA raiz local (openssl, chave `0600`) e emite certificados por host para **reescrever cabeçalhos em HTTPS** antes de repassar ao destino. O upstream é validado com as raízes do sistema (o proxy não confia em si mesmo). Instale a CA com o comando exibido na interface. |
| **DNS seguro DoH/DoT** | Resolvedor DNS puro em Node (codec RFC 1035) com **Quad9 e Mullvad** via DoH (HTTP/2, RFC 8484) e DoT (TLS 853), cache, fallback para o DNS do sistema e estatísticas ao vivo. |
| **Telemetry Blocker** | Motor de regras DNS/host estilo Pi-hole: filtra o domínio **antes** de conectar — a requisição nem sai da máquina. Blocklist padrão (Microsoft, Google Analytics, Adobe, Discord, trackers de jogos…) + filtros regex customizados. |
| **Per-App Rule Control** | Regras por processo de origem (identificado via `/proc`: porta efêmera → inode → PID): `clean` (higieniza), `tor` (rota anônima), `block` (nega tudo) e bloqueio de telemetria por app. |
| **Rota Tor (opcional)** | Processos com regra `tor` são roteados pela rede Tor via SOCKS (exige Tor rodando com `SocksPort`, ex. `9052`). Fail-closed: sem Tor disponível, a conexão é **negada** em vez de vazar direto. IP mascarado exibido no dashboard. |
| **Silenciador em segundo plano** | Bloqueia conexões iniciadas com a tela bloqueada (loginctl) ou por aplicações sem janela em foco (X11 `_NET_WM_PID`). Detecção fail-open — nunca derruba tráfego legítimo por erro de detecção. |
| **Notificações desktop (Dead Switch)** | Avisa via `notify-send` quando uma conexão é negada ou telemetria é bloqueada, com rate-limit anti-spam. |
| **Modo transparente (TUN)** | Script `install/nulltunnel-tun.sh` (iptables REDIRECT) envia o tráfego de **todas** as apps para o proxy; o destino original é recuperado via conntrack. Requer root. |
| **Armazenamento criptografado** | Regras e logs cifrados com **AES-256-GCM** em repouso (chave `0600` em `key.bin`), mantendo a hash-chain verificável linha a linha. Equivalente ao SQLCipher da spec, sem dependência nativa. |
| **Dark-Hole / Deny** | Regra `block` responde com negação (HTTP 403 / SOCKS `not allowed`) e registra o evento. |
| **Dashboard ao vivo** | Traffic Matrix com anel de estado, métricas de sessão (sanitizados, telemetria bloqueada, banda economizada, IP de saída), feed SSE em tempo real e **Header Inspector** (diff original × limpo). |
| **Auditoria hash-chain** | Todo evento é selado numa cadeia HMAC-SHA256 (mesma arquitetura do NullGuard); `audit-verify` prova a integridade do log. |
| **Ecossistema Null** | Aprovação silenciosa de peers (NullPass/NullLock/NullGuard são auto-aprovados), marcadores em `<data_dir>/peers/` e heartbeat `status.json` (fail-closed). |
| **Janela nativa** | Electron no estilo do NullPass/NullGuard (preto + roxo, glassmorphism, barra de título própria). Fechar a janela **não para o proxy** — vai para a bandeja e continua em segundo plano. |

## Manual técnico detalhado

Para entender **como cada função funciona por dentro** (identificação de
processo, decisão, sanitizer, MITM, DoH, Tor, muter, criptografia, hash-chain),
como cada uma foi testada com tráfego real e exemplos práticos:

→ **[`docs/FUNCIONAMENTO.md`](docs/FUNCIONAMENTO.md)**

## Identidade visual

Tema **Null** idêntico aos irmãos: fundo `#060609`, roxo-violeta
`#a78bfa` / `#8b5cf6`, vidro fosco e grade de fundo. Cores de estado do
tráfego (spec): `clean` roxo neon, `block` laranja queimado, `deny` vermelho,
`tor` violeta suave. Tipografia mono (JetBrains Mono/Fira Code) para IPs,
portas, domínios e cabeçalhos.

## Instalação e uso

### A partir do release (recomendado)

```bash
tar xzf nulltunnel-0.1.0-linux-x64.tar.gz
cd nulltunnel-0.1.0 && ./install.sh
```

Depois busque por **NullTunnel** no menu de aplicativos (ícone de escudo roxo
com túnel de tráfego — família Null) ou rode `nulltunnel-gui`.

> O instalador baixa o Electron (~1 download) na primeira execução. Sem
> sudo: instala tudo em `~/.local/` (engine, janela, ícone, entrada de menu)
> e um serviço systemd do usuário para manter o proxy ativo no login.

### Do código-fonte

```bash
./install/install.sh          # engine + janela nativa + serviço systemd (opcional)

nulltunnel-gui                # abre a janela (ou busque por NullTunnel no menu)
```

Depois de instalado, configure o proxy do sistema (ou do app desejado) para:

```
127.0.0.1:9050     (HTTP ou SOCKS5)
```

O dashboard roda **somente na janela nativa** — o daemon exige um token de
acesso que só a janela conhece (navegador recebe `403`).

- **Fechar (✕)** → esconde para a bandeja; o proxy continua higienizando.
- **Bandeja** → Abrir NullTunnel · Parar proxy (daemon) · Sair.

## Desenvolvimento (sem instalar)

```bash
node engine/cli.js init          # cria ~/.nulltunnel (config cifrado) padrão
node engine/cli.js daemon        # sobe o proxy (9050) + dashboard (3978)
node engine/cli.js status        # resumo do estado
node engine/cli.js audit-verify  # verifica a cadeia de auditoria
node engine/cli.js mitm-ca       # (re)gera a CA raiz e mostra como instalar
node engine/cli.js stop          # encerra o daemon

# modo transparente (root): encaminha todo o tráfego da máquina
sudo ./install/nulltunnel-tun.sh start   # stop para desfazer

npm --prefix desktop start       # abre a janela nativa (Electron)
```

Teste rápido com `curl`:

```bash
curl -x http://127.0.0.1:9050 https://example.com/     # HTTP/HTTPS via proxy
curl --socks5 127.0.0.1:9050 http://example.com/        # SOCKS5
```

## Estrutura

```
engine/    daemon (API + SSE), proxy SOCKS5/HTTP, sanitizer, blocklist,
           regras, identificação de processo (/proc), auditoria hash-chain,
           protocolo de peers, MITM (CA + certs), DoH/DoT, armazenamento
           cifrado, silenciador, notificações, TUN/conntrack, CLI
web/       dashboard (HTML/CSS/JS) — identidade Null
desktop/   janela nativa Electron (main, preload, assets, instalador)
install/   install.sh, lançador, .desktop, serviço systemd, ícone
```

## Release

```bash
./scripts/release.sh          # gera dist/nulltunnel-<versão>-linux-x64.tar.gz
```

O pacote é auto-contido: engine, web, janela nativa, instalador e ícone —
extraia e rode `./install.sh` na máquina de destino.

## Validação

Todos os módulos foram testados com tráfego real (curl/openssl/Electron):
sanitização HTTP e HTTPS (MITM), bloqueio de telemetria, rota Tor (SOCKS
simulado + fake Tor), DoH/DoT reais contra Quad9/Mullvad, silenciador,
notificações (fake notify-send), criptografia em repouso e hash-chain
(`audit-verify`). A interface foi validada função por função num walkthrough
automatizado no Electron (27/27 testes).

## Pendências (vs. especificação)

- **SQLite + SQLCipher** — hoje a proteção em repouso é AES-256-GCM por
  arquivo (equivalente ao contrato da spec, sem dependência nativa).
- **Core em Rust + Tauri v2** — mantido Node/Electron, mesma stack dos irmãos.
- **Tor real** — a rota é implementada e fail-closed, mas exige o daemon Tor
  instalado (não vem com o NullTunnel); testada com SOCKS5 simulado.
- **eBPF/TUN real** — o script iptables+conntrack está pronto, mas requer
  root para criar a interface (validado sintaticamente e o resolver
  conntrack testado com linhas reais).
- **Windows/macOS** — identificação de processo é Linux (`/proc`) e o
  serviço é systemd.
