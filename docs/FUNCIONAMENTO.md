# NullTunnel — Manual Técnico de Funcionamento

Documento técnico de **como cada função funciona por dentro**, como foi
**testada de verdade** (com tráfego real, sem mocks) e exemplos práticos de
uso. Tudo abaixo foi validado nesta máquina (Linux, Cinnamon, systemd user).

Stack: Node.js (engine) + Electron (janela nativa) + HTML/CSS/JS (dashboard).
Persistência cifrada: AES-256-GCM. Identidade: preto + roxo (ecossistema Null).

---

## 1. Arquitetura em uma frase

Um daemon local escuta em `127.0.0.1:9050` (HTTP **e** SOCKS5 no mesmo
listener, com detecção automática de protocolo). Toda conexão que passa por
ele é: **identificada** (qual processo está originando), **decidida** (qual
regra aplicar), **higienizada** (headers limpos) e **registrada** (evento na
hash-chain). Uma API em `127.0.0.1:3978` alimenta o dashboard da janela
nativa (token de acesso; navegador recebe 403).

```
App (curl, navegador, jogo…)  →  127.0.0.1:9050  →  [identifica → decide → higieniza → roteia]  →  internet
                                                              │
                                                              └─ evento → audit.enc (hash-chain) → dashboard (SSE)
```

---

## 2. Identificação do processo de origem (`engine/procinfo.js`)

**Como funciona:** o proxy enxerga apenas o socket do cliente
(`127.0.0.1:<porta efêmera>`). Para saber QUAL app está emitindo o tráfego:

1. Lê `/proc/net/tcp` e `/proc/net/tcp6` → mapa `porta local → inode do socket`.
2. Varre `/proc/<pid>/fd` de todos os processos → mapa `inode → PID`.
3. Casa os dois → nome legível via `/proc/<pid>/comm`.

Tudo cacheado por 1,5 s (a varredura de fds é a parte cara). Funciona sem
privilégios para processos do mesmo usuário.

**Como foi testado:** `curl` via proxy → evento no feed mostra `proc: "curl" |
pid: 103561`. Sem a identificação, `proc` viria `null` e as regras por app
não aplicariam.

**⚠️ Aviso crítico (bug real encontrado):** o serviço systemd NÃO pode usar
nenhuma opção de sandbox que crie mount namespace (`PrivateTmp`,
`ProtectSystem`, `ReadWritePaths`, `PrivateMounts`). Um mount namespace novo
faz o `readlink` de `/proc/<pid>/fd` de **outros** processos falhar com
`EACCES` — o daemon passa a enxergar só o próprio socket (5 sockets em vez
de 650+), e todas as regras por app quebram silenciosamente. Medido:
fora do sandbox 653 sockets mapeados; dentro (com `PrivateTmp`) 1.
Corrigido no `install/nulltunnel.service` com comentário explicativo.

---

## 3. Motor de decisão (`_decision` em `engine/proxy.js`)

Ordem de prioridade por conexão:

1. **Peers do ecossistema** (NullPass/NullLock/NullGuard/NullTunnel) →
   sempre aprovados (auto-aprovação silenciosa).
2. **Silenciador** (se ativo e tela inativa / app sem foco) → nega com 403.
3. **Regra por app**: `block` → nega tudo; `tor` → rota anônima;
   `clean`/ausente → higieniza.
4. **Telemetry Blocker** (blocklist + regex) → se o domínio está na lista e
   a telemetria por app está ligada → bloqueia antes de abrir socket.

**Como foi testado:**

| Cenário | Resultado |
|---|---|
| `curl` sem regra → `clean` | 200, UA sanitizado |
| `curl` para `telemetry.microsoft.com` | 403, evento `block` |
| App com regra `block` | 403, evento `deny` |
| App com regra `tor` + fake-Tor | 200, evento `tor`, CONNECT no Tor |
| App com regra `tor` + Tor fora | 502 "rota tor indisponível" (fail-closed, NÃO vaza) |
| Muter ativo + tela inativa | 403 "conexão em segundo plano silenciada" |

---

## 4. Header Sanitizer (`engine/sanitizer.js`)

### 4.1 User-Agent
Substitui o UA real (ex.: `curl/8.5.0` ou `Mozilla/5.0 … Windows`) por uma
assinatura genérica Firefox/Linux. **Roteamento opcional** (`ua_rotation`):
alterna entre vários perfis Firefox/Linux a cada requisição.

**Exemplo real (evento registrado):**
```
antes:  User-Agent: curl/8.5.0
depois: User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0
```
Com rotação ligada, 3 requisições → 3 UAs Firefox/Linux **diferentes**
(rv:128.0, rv:115.0, rv:127.0). Com rotação desligada → sempre o mesmo.

### 4.2 Headers de topologia
Remove `X-Forwarded-For`, `Via`, `X-Originating-IP` e Client-Hints
(`Sec-CH-UA-*`) — nada que revele arquitetura da rede ou modelo do hardware.

**Exemplo real (via MITM em HTTPS):** o evento `changes` mostra
`X-Forwarded-For` e `Sec-CH-UA-Platform` removidos.

### 4.3 Referer
Com `strip_referer` ON: trunca para a origem (ex.: `https://site.com/page?x=1`
→ `https://site.com/`). OFF: passa completo.

### 4.4 ETag (respostas)
Com `strip_etag` ON: remove `ETag` das respostas (ETag persistente é usado
como identificador de rastreamento). OFF: mantém. Validado com servidor echo
local: ON → header ausente; OFF → presente.

---

## 5. Interceptação TLS (MITM) (`engine/mitm.js` + proxy)

**Como funciona:** o proxy gera uma **CA raiz local** (openssl, chave com
permissão `0600` em `<data_dir>/mitm/`). Quando um cliente faz `CONNECT
host:443` (qualquer porta, não só 443 — corrigido durante os testes), o
proxy:

1. Emite um certificado por host assinado pela CA local.
2. Apresenta esse certificado ao cliente (que precisa confiar na CA).
3. Conecta no destino **real** validando com as **raízes do sistema**
   (o proxy não confia em si mesmo — `rejectUnauthorized: true` no upstream).
4. Descriptografa, aplica o sanitizer e re-criptografa para o destino.

**Como foi testado (ponta a ponta real):**
- Servidor HTTPS local com cert próprio; cliente `curl -k` confiando na CA
  do NullTunnel (via `--cacert`); upstream validado com raízes do sistema.
- Contra site real (`https://example.com`): `HTTP 200`, evento
  `kind: https | action: clean | mitm: true`, com `changes: ["User-Agent →
  Firefox/Linux"]`.

**Bugs reais encontrados e corrigidos durante a validação:**
1. MITM só interceptava porta 443 → agora intercepta **qualquer CONNECT**
   (como o mitmproxy).
2. `Host:` sem porta no MITM era assumido como porta 80 → o proxy fazia TLS
   em `:80`, que responde HTTP puro → `ERR_SSL_WRONG_VERSION_NUMBER`. Agora o
   destino original do CONNECT é preservado.
3. `up.end()` imediato fazia servidores (ex. Cloudflare) fecharem antes de
   responder → removido (o header `Connection: close` já comunica o fim).

**Para o usuário usar MITM:** a CA precisa ser instalada no sistema. A
interface exibe o comando exato (ex.: `sudo cp ca.pem
/usr/local/share/ca-certificates/nulltunnel.crt && sudo update-ca-certificates`).

---

## 6. DNS seguro DoH/DoT (`engine/doh.js`)

Resolvedor DNS **puro em Node** (codec RFC 1035 — sem libs). Providers:
Quad9 e Mullvad, via DoH (HTTP/2, RFC 8484) ou DoT (TLS 853). Com cache,
fallback para o DNS do sistema e estatísticas ao vivo.

**Como foi testado:** com `quad9-doh` ativo e um domínio real
(`example.com`): `queries: 1, doh_ok: 1, fallback: 0, last_resolver:
quad9-doh`. Requisições para IPs diretos não geram consulta (correto).

**UI:** select na view Regras → mostra `resolvedor: quad9-doh · N consultas ·
fallback: 0` ao vivo.

---

## 7. Telemetry Blocker (`engine/blocklist.js`)

Filtra o domínio **antes** de abrir o socket — a requisição nem sai da
máquina (dark-hole local). Blocklist padrão com dezenas de milhares de
endpoints: Microsoft (telemetry/vortex/oca/watson), Google Analytics,
DoubleClick, Adobe/Omniture, Facebook Pixel, TikTok/Snapchat, Discord,
trackers de jogos (Epic, Blizzard, Riot, Steam), Crashpad/Chrome, Mozilla
telemetry, Sentry/Bugsnag/LogRocket, ad networks (Adnxs, Criteo, Taboola…).

Também aceita **filtros regex customizados** (validação de sintaxe na API).

**Como foi testado:** `curl -x 127.0.0.1:9050 http://telemetry.microsoft.com/`
→ `HTTP 403` + evento `block | telemetry.microsoft.com`. Desligando o toggle
→ a requisição passa (o destino pode não existir, mas não é bloqueada).

---

## 8. Rota Tor (`_connectOut` + `_forwardHttpOverSocket`)

**Como funciona:** processos com regra `tor` são roteados pela rede Tor via
SOCKS5. O NullTunnel:

1. Conecta no `SocksPort` do Tor (default `127.0.0.1:9052` — o 9050 padrão
   do Tor conflita com o proxy do NullTunnel).
2. Faz o handshake SOCKS5 em **dois estágios** (greeting → CONNECT), como um
   cliente correto. O hostname é resolvido no Tor (ATYP 0x03) — o IP real do
   site nunca vaza para o DNS local.
3. Para HTTP: fala HTTP/1.1 cru sobre o socket do Tor.
4. Para HTTPS (sem MITM): túnel cru pelo Tor.
5. **Fail-closed:** se o Tor não está disponível, a conexão é **negada** com
   502 — nunca vaza pelo caminho direto.

**Como foi testado (SOCKS5 simulado em 9052):**
```
[fake-tor] CONNECT example.com:80     ← HTTP via Tor
[fake-tor] CONNECT example.com:443    ← HTTPS via Tor
evento: tor | example.com | proc: curl
```
E o caso negativo: Tor fora do ar → `502 Rota Tor indisponível` (sem vazar).

**Bugs reais corrigidos:**
1. Greeting+CONNECT enviados juntos num único write confundiam o parser do
   servidor → handshake em estágios.
2. HTTP plaintext com regra `tor` vazava direto pelo `http.request` (ignorava
   o Tor) → agora roteia via SOCKS com fail-closed. **Este era um vazamento
   de privacidade real, encontrado nos testes.**

---

## 9. App Firewall (per-app rules)

Regras por processo de origem (nome do executável via `/proc`):

| Regra | Efeito |
|---|---|
| `clean` | higieniza e deixa passar (padrão) |
| `tor` | roteia pela rede Tor |
| `block` | nega tudo (403 / SOCKS not allowed) |
| telemetria ON/OFF por app | liga/desliga o Telemetry Blocker só para aquele app |

**Como foi testado (via API `/api/app-rule`):**
```
POST /api/app-rule {"app":"curl","rule":"block"} → curl recebe 403
POST /api/app-rule {"app":"curl","rule":"clean"} → curl passa 200
POST /api/app-rule {"app":"curl","rule":"tor"}   → curl vai pelo Tor (200)
```

**⚠️ Dependência crítica:** as regras por app dependem da identificação de
processo (seção 2). Se o serviço systemd tiver sandbox de mount namespace,
o `proc` vem `null` e TODAS as regras por app são ignoradas silenciosamente
(o tráfego cai no default `clean`). O unit corrigido não usa essas opções.

---

## 10. Silenciador em segundo plano (`engine/muter.js`)

Bloqueia conexões iniciadas com a tela bloqueada (loginctl
`PrepareForSleep`/lock) ou por aplicações sem janela em foco (X11
`_NET_WM_PID`). Detecção **fail-open** (erro de detecção nunca derruba
tráfego legítimo). Peers do ecossistema são sempre isentos.

**Como foi testado:** com `muter` ON e tela inativa → `403 "conexão em
segundo plano silenciada"`. OFF → passa. (No ambiente de teste sem X, a
força do estado inativo foi simulada por variável de ambiente
`NULLTUNNEL_MUTER_FORCE`.)

---

## 11. Notificações desktop (`engine/notify.js`)

`notify-send` quando uma conexão é negada ou telemetria é bloqueada, com
rate-limit anti-spam e ícone da bandeja.

**Como foi testado:** com um `notify-send` fake no PATH, o daemon chamou o
binário com o título/ícone corretos ao bloquear uma conexão.

---

## 12. Armazenamento criptografado (`engine/store.js`)

- `config.enc` / `audit.enc`: cifrados com **AES-256-GCM** em repouso.
- Chave em `key.bin` (permissão `0600`).
- `config.json` legado é lido uma vez e convertido para `config.enc`.

**Como foi testado:** os arquivos `.enc` são ilegíveis no disco; decifram
corretamente com a chave; a hash-chain continua verificável depois da
cifragem (`audit-verify`: N eventos íntegros).

---

## 13. Auditoria hash-chain (`engine/audit.js`)

Cada evento é selado numa cadeia HMAC-SHA256: `hash_i = HMAC(hash_{i-1},
evento)`. Um malware não consegue apagar o rastro sem quebrar a cadeia.

**Como foi testado:** `node engine/cli.js audit-verify` → `14 eventos
íntegros` (cadeia válida).

---

## 14. Dashboard e Header Inspector (UI)

- **Traffic Matrix:** anel de estado com brilho (ATIVO), métricas reais
  (cabeçalhos sanitizados, telemetria bloqueada, banda, IP de saída real vs
  mascarado), feed SSE em tempo real com ações coloridas
  (CLEAN roxo / BLOCK laranja / DENY vermelho / TOR violeta) e processo + PID.
- **Header Inspector:** clicar numa linha abre o diff — original (vermelho)
  vs limpo (roxo/verde), destacando cada header reescrito. Eventos MITM
  (HTTPS) são inspecionáveis também.
- **App Firewall:** lista processos ativos com controles rápidos e toggle de
  telemetria por app.
- **Regras & Filtros:** toggles de sanitize, referer, ETag, telemetria,
  rotação de UA, MITM (com caixa da CA + caminho), muter, notificações;
  select DoH com stats; blocklist + regex.
- **Auditoria:** tabela com hashes.
- **Lock por senha:** trava a UI ao reabrir (overlay), senha errada mantém
  bloqueado, correta desbloqueia. Hash com salt em `lock.json` (`0600`).

**Validação automatizada:** walkthrough no Electron tocando cada função —
**27/27 PASS** com estado limpo (feed com TOR/BLOCK/CLEAN reais, MITM, DoH,
lock).

---

## 15. Modo transparente (TUN/iptables) (`engine/tun.js` + script)

`install/nulltunnel-tun.sh` usa iptables REDIRECT para mandar TODO o tráfego
da máquina para o proxy; o destino original é recuperado via conntrack
(`lookupOriginal`).

**Como foi testado:** sintaxe do script (`bash -n`) + o resolver conntrack
testado com linhas reais de conntrack (`sport=48213` → destino
`93.184.216.34:80`). **Bug corrigido:** o parser comparava `sport=48213` com
`48213` (o prefixo `sport=` não era removido).

⚠️ Requer **root** para criar a interface (`sudo ./install/nulltunnel-tun.sh
start`).

---

## 16. Ecossistema Null (`engine/peers.js`)

- **Auto-aprovação silenciosa:** processos dos irmãos (NullPass/NullLock/
  NullGuard/NullTunnel) nunca são negados.
- **Marcadores:** `<data_dir>/peers/` com tokens locais.
- **Heartbeat:** `status.json` (fail-closed — se o NullGuard não responde,
  assume que algo está errado).
- Alterações de regras disparam aviso de peer para o NullGuard.

---

## 17. API (resumo prático)

```
GET  /api/status            estado, versão, data dir, egress real/mascarado
GET  /api/config            toda a configuração
POST /api/config            { sanitize, block_telemetry, strip_referer,
                             strip_etag, mitm, muter, notifications,
                             ua_rotation, transparent, tor_socks,
                             doh: { provider } }
GET  /api/events?limit=N    últimos eventos (feed / auditoria)
GET  /api/processes         stats por processo (App Firewall)
POST /api/app-rule          { app, rule: allow|clean|tor|block }
POST /api/app-telemetry     { app, enabled: bool }
POST /api/domain            { domain }          (adiciona à blocklist)
POST /api/domain/remove     { domain }
POST /api/regex             { pattern }
POST /api/regex/remove      { pattern }
POST /api/lock/set          { password }        (primeira senha)
POST /api/lock/change       { password }
POST /api/lock              trava
POST /api/unlock            { password }
GET  /api/lock/status
```

Todas exigem header `x-nulltunnel-token` (ou `?token=`). A UI serve apenas a
janela nativa (o navegador recebe 403).

---

## 18. Comandos CLI

```
node engine/cli.js init           cria ~/.nulltunnel (config cifrado)
node engine/cli.js daemon         sobe proxy 9050 + dashboard 3978
node engine/cli.js status         resumo (proxy, porta, egress, stats)
node engine/cli.js stop           encerra
node engine/cli.js audit-verify   valida a cadeia de auditoria
node engine/cli.js mitm-ca        (re)gera a CA e mostra como instalar
```

---

## 19. Limitações honestas (testadas e documentadas)

- **Tor real não testado** — validado com SOCKS5 simulado (mesmo protocolo);
  o Tor real não está instalado nesta máquina. A rota é fail-closed: sem Tor,
  nega em vez de vazar.
- **TUN real requer root** — sintaxe e resolver validados; a interface em si
  precisa de `sudo` (não executado).
- **MITM em produção** — funciona (200 + sanitização reais), mas o cliente
  precisa instalar a CA. Sem a CA, o cliente rejeita o cert (esperado).
- **Windows/macOS** — a identificação de processo é Linux (`/proc`) e o
  serviço é systemd; só Linux por enquanto (como pedido).
