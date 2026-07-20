#!/usr/bin/env node
'use strict';

const { IgApiClient, IgLoginTwoFactorRequiredError, IgCheckpointError } = require('instagram-private-api');
const express  = require('express');
const http     = require('http');
const { Server } = require('socket.io');
const session  = require('express-session');
const fs       = require('fs-extra');
const path     = require('path');

// ─── Veri klasörleri ──────────────────────────────────────────────────────────
const DATA_DIR      = path.join(__dirname, 'data');
const ACCOUNTS_FILE = path.join(DATA_DIR, 'accounts.json');
const SESSIONS_DIR  = path.join(DATA_DIR, 'sessions');
fs.ensureDirSync(DATA_DIR);
fs.ensureDirSync(SESSIONS_DIR);
if (!fs.existsSync(ACCOUNTS_FILE)) fs.writeJsonSync(ACCOUNTS_FILE, []);

// ─── Express + Socket.io ──────────────────────────────────────────────────────
const app    = express();
const server = http.createServer(app);
const io     = new Server(server);

app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET || 'ig-dm-secret-2024',
  resave: false,
  saveUninitialized: true,
}));

// ─── Yardımcılar ──────────────────────────────────────────────────────────────
const sleep   = (ms) => new Promise(r => setTimeout(r, ms));
const randInt = (min, max) => Math.floor(Math.random() * (max - min + 1)) + min;

function loadAccounts()  { return fs.readJsonSync(ACCOUNTS_FILE); }
function saveAccounts(a) { fs.writeJsonSync(ACCOUNTS_FILE, a, { spaces: 2 }); }
function sessionPath(u)  { return path.join(SESSIONS_DIR, `${u}.json`); }

const igClients  = {};   // username → IgApiClient
const pending2FA = {};   // username → { ig, twoFactorInfo? , checkpoint? }

function buildClient(username) {
  const ig = new IgApiClient();
  ig.state.generateDevice(username);
  return ig;
}
async function tryLoadSession(ig, username) {
  const f = sessionPath(username);
  if (!fs.existsSync(f)) return false;
  try { await ig.state.deserialize(fs.readJsonSync(f)); return true; } catch { return false; }
}
async function persistSession(ig, username) {
  const s = await ig.state.serialize();
  delete s.constants;
  fs.writeJsonSync(sessionPath(username), s, { spaces: 2 });
}

// ─── REST API ─────────────────────────────────────────────────────────────────

app.get('/api/accounts', (_, res) => {
  res.json(loadAccounts().map(a => ({
    username:   a.username,
    note:       a.note || '',
    hasSession: fs.existsSync(sessionPath(a.username)),
    loggedIn:   !!igClients[a.username],
  })));
});

app.post('/api/accounts', (req, res) => {
  const { username, password, note } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Kullanıcı adı ve şifre zorunlu' });
  const accounts = loadAccounts();
  if (accounts.find(a => a.username === username))
    return res.status(409).json({ error: 'Bu hesap zaten kayıtlı' });
  accounts.push({ username: username.trim(), password, note: note || '' });
  saveAccounts(accounts);
  res.json({ ok: true });
});

app.delete('/api/accounts/:username', (req, res) => {
  const { username } = req.params;
  saveAccounts(loadAccounts().filter(a => a.username !== username));
  const sp = sessionPath(username);
  if (fs.existsSync(sp)) fs.removeSync(sp);
  delete igClients[username];
  res.json({ ok: true });
});

app.post('/api/login', async (req, res) => {
  const { username } = req.body;
  const account = loadAccounts().find(a => a.username === username);
  if (!account) return res.status(404).json({ error: 'Hesap bulunamadı' });

  const ig = buildClient(username);
  if (await tryLoadSession(ig, username)) {
    try {
      await ig.account.currentUser();
      igClients[username] = ig;
      return res.json({ status: 'ok', message: 'Kayıtlı oturum yüklendi' });
    } catch {}
  }

  await sleep(randInt(800, 2000));
  try {
    await ig.simulate.preLoginFlow();
    await ig.account.login(account.username, account.password);
    void ig.simulate.postLoginFlow();
    await persistSession(ig, username);
    igClients[username] = ig;
    res.json({ status: 'ok', message: 'Giriş başarılı' });
  } catch (err) {
    if (err instanceof IgLoginTwoFactorRequiredError) {
      pending2FA[username] = { ig, twoFactorInfo: err.response.body.two_factor_info };
      return res.json({ status: '2fa', message: '2FA kodu gerekiyor' });
    }
    if (err instanceof IgCheckpointError) {
      pending2FA[username] = { ig, checkpoint: true };
      return res.json({ status: 'checkpoint', message: 'Güvenlik doğrulaması gerekiyor' });
    }
    res.status(401).json({ error: err.message });
  }
});

app.post('/api/2fa', async (req, res) => {
  const { username, code } = req.body;
  const p = pending2FA[username];
  if (!p || !p.twoFactorInfo) return res.status(400).json({ error: '2FA beklemiyor' });
  try {
    await p.ig.account.twoFactorLogin({
      username,
      verificationCode:    code.trim(),
      twoFactorIdentifier: p.twoFactorInfo.two_factor_identifier,
      verificationMethod:  '1',
      trustThisDevice:     '1',
    });
    void p.ig.simulate.postLoginFlow();
    await persistSession(p.ig, username);
    igClients[username] = p.ig;
    delete pending2FA[username];
    res.json({ status: 'ok', message: 'Giriş başarılı' });
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
});

app.post('/api/checkpoint/:username', async (req, res) => {
  const { username } = req.params;
  const p = pending2FA[username];
  if (!p || !p.checkpoint) return res.status(400).json({ error: 'Checkpoint beklemiyor' });
  const account = loadAccounts().find(a => a.username === username);
  try {
    await p.ig.challenge.auto(true);
    await p.ig.account.login(account.username, account.password);
    await persistSession(p.ig, username);
    igClients[username] = p.ig;
    delete pending2FA[username];
    res.json({ status: 'ok' });
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
});

app.get('/api/threads/:username', async (req, res) => {
  const ig = igClients[req.params.username];
  if (!ig) return res.status(401).json({ error: 'Giriş yapılmamış' });
  try {
    const inbox = ig.feed.directInbox();
    const threads = [];
    let page = 0;
    do {
      threads.push(...await inbox.items());
      page++;
      await sleep(randInt(400, 900));
    } while (inbox.isMoreAvailable() && page < 15);
    res.json(threads.map(t => ({
      thread_id:    t.thread_id,
      thread_title: t.thread_title || '',
      users:        (t.users || []).map(u => u.username),
      is_group:     t.is_group,
    })));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── Socket.io — gönderim ─────────────────────────────────────────────────────
io.on('connection', (socket) => {
  socket.on('start_send', async (opts) => {
    const { accounts, threadIds, messages, delayMin, delayMax, typingDuration, loopCount } = opts;
    const emit = (type, text) => socket.emit('log', { type, text });

    const clients = accounts.map(u => ({ ig: igClients[u], username: u })).filter(c => !!c.ig);
    if (!clients.length) { emit('error', 'Giriş yapmış hesap yok'); return; }

    emit('info', `Başlıyor — ${clients.length} hesap | ${threadIds.length} grup | ${messages.length} mesaj | ${loopCount} tur`);

    let totalSent = 0;
    let stopped   = false;
    socket.once('stop_send', () => { stopped = true; emit('warn', 'Kullanıcı tarafından durduruldu.'); });

    for (let loop = 1; loop <= loopCount && !stopped; loop++) {
      emit('info', `── Tur ${loop} / ${loopCount} ──`);
      for (const msg of messages) {
        if (stopped) break;
        for (const { ig, username } of clients) {
          if (stopped) break;
          for (const threadId of threadIds) {
            if (stopped) break;
            try {
              await sleep(randInt(200, 600));
              if (typingDuration > 0) {
                await ig.request.send({
                  url:    `/api/v1/direct_v2/threads/${threadId}/activity_indicator/`,
                  method: 'POST',
                  form:   { activity: 'typing', client_context: String(Date.now()) },
                }).catch(() => {});
                await sleep(typingDuration);
              }
              await ig.entity.directThread(threadId).broadcastText(msg);
              totalSent++;
              emit('success', `[${username}] → ${threadId.slice(0,18)}…  "${msg.slice(0,50)}${msg.length>50?'…':''}"`);
              await persistSession(ig, username);
              await sleep(randInt(delayMin, delayMax));
            } catch (err) {
              emit('error', `[${username}] Gönderilemedi: ${err.message}`);
              await sleep(randInt(5000, 12000));
            }
          }
        }
      }
    }
    emit('done', `Tamamlandı — toplam ${totalSent} mesaj gönderildi.`);
  });
});

// ─── Gömülü HTML arayüzü ──────────────────────────────────────────────────────
const HTML = /* html */`<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Instagram DM Aracı</title>
<script src="/socket.io/socket.io.js"></script>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#0a0a0f;color:#e0e0e8;min-height:100vh}
:root{--a:#c13584;--a2:#833ab4;--g:#2ecc71;--r:#e74c3c;--y:#f39c12;--s:#16161e;--b:#2a2a3a}
header{background:linear-gradient(135deg,var(--a2),var(--a));padding:16px 24px;display:flex;align-items:center;gap:12px}
header h1{font-size:1.15rem;font-weight:700;color:#fff}
header small{font-size:.75rem;opacity:.8;color:#fff;display:block;margin-top:2px}
.wrap{display:grid;grid-template-columns:300px 1fr;height:calc(100vh - 58px)}
.side{background:var(--s);border-right:1px solid var(--b);overflow-y:auto;display:flex;flex-direction:column}
.sec{padding:14px;border-bottom:1px solid var(--b)}
.sec h2{font-size:.7rem;text-transform:uppercase;letter-spacing:.1em;color:#777;margin-bottom:10px}
.main{display:flex;flex-direction:column;overflow:hidden}
.tabs{display:flex;background:var(--s);border-bottom:1px solid var(--b)}
.tab{padding:11px 18px;font-size:.82rem;cursor:pointer;border-bottom:2px solid transparent;transition:.2s;white-space:nowrap}
.tab.on{border-bottom-color:var(--a);color:var(--a)}
.pane{flex:1;overflow-y:auto;padding:18px;display:none}
.pane.on{display:block}
input,textarea,select{width:100%;background:#0f0f1a;border:1px solid var(--b);color:#e0e0e8;border-radius:6px;padding:7px 10px;font-size:.82rem;font-family:inherit;outline:none;transition:.2s}
input:focus,textarea:focus,select:focus{border-color:var(--a)}
textarea{resize:vertical;min-height:110px}
lbl{font-size:.76rem;color:#999;display:block;margin-bottom:3px;margin-top:9px}
lbl:first-child{margin-top:0}
btn{display:inline-block;cursor:pointer;border:none;border-radius:6px;padding:7px 14px;font-size:.82rem;font-weight:600;transition:.2s}
.bp{background:linear-gradient(135deg,var(--a2),var(--a));color:#fff}
.bp:hover{opacity:.85}
.bs{padding:4px 9px;font-size:.72rem}
.bd{background:#3a1010;color:var(--r);border:1px solid #5a2020}
.bg{background:#0f3a1e;color:var(--g);border:1px solid #1a5a30}
.row{display:flex;gap:7px;margin-top:8px}
.card{background:#0f0f1a;border:1px solid var(--b);border-radius:7px;padding:9px 11px;margin-bottom:7px;display:flex;align-items:center;gap:7px}
.card .nm{flex:1;font-size:.82rem;font-weight:600}
.badge{font-size:.62rem;padding:2px 6px;border-radius:9px;font-weight:700}
.bon{background:#0f3a1e;color:var(--g)}
.boff{background:#3a1010;color:var(--r)}
.bses{background:#1a2a3a;color:#5bc8fa}
.ti{display:flex;align-items:center;gap:7px;padding:7px 9px;border-radius:6px;cursor:pointer;margin-bottom:3px;transition:.15s}
.ti:hover{background:#1f1f2e}
.ti.sel{background:#2a1540;border:1px solid var(--a)}
.ti input[type=checkbox]{width:auto;accent-color:var(--a)}
.ti .tn{font-size:.8rem;flex:1}
.ti .tm{font-size:.68rem;color:#666}
#logBox{background:#080810;border-radius:7px;padding:11px;font-family:'Courier New',monospace;font-size:.75rem;min-height:280px;max-height:calc(100vh - 200px);overflow-y:auto;border:1px solid var(--b)}
.li{color:#5bc8fa}.ls{color:var(--g)}.le{color:var(--r)}.lw{color:var(--y)}.ld{color:#c084fc;font-weight:700}
.sg{display:grid;grid-template-columns:1fr 1fr;gap:9px;margin-top:9px}
.sb{background:#0f0f1a;border:1px solid var(--b);border-radius:7px;padding:10px}
#toast{position:fixed;bottom:18px;right:18px;background:#1e1e30;border:1px solid var(--b);border-radius:7px;padding:9px 16px;font-size:.8rem;transform:translateY(80px);transition:.3s;z-index:99}
#toast.show{transform:translateY(0)}
#toast.ok{border-color:var(--g);color:var(--g)}
#toast.er{border-color:var(--r);color:var(--r)}
.ov{display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:100;align-items:center;justify-content:center}
.ov.open{display:flex}
.modal{background:var(--s);border:1px solid var(--b);border-radius:11px;padding:26px;width:320px;max-width:90vw}
.modal h3{margin-bottom:14px;font-size:.95rem}
.modal p{font-size:.8rem;color:#aaa;margin-bottom:12px;line-height:1.5}
.sc{font-size:.7rem;color:var(--a);margin-left:auto}
@media(max-width:650px){.wrap{grid-template-columns:1fr;grid-template-rows:auto 1fr}.side{max-height:38vh}}
</style>
</head>
<body>
<header>
  <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2"><rect x="2" y="2" width="20" height="20" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r="1.5" fill="white" stroke="none"/></svg>
  <div><h1>Instagram DM Otomasyon Aracı</h1><small>Çoklu Hesap · 2FA · Anti-Ban · Typing Efekti</small></div>
</header>

<div class="wrap">
  <div class="side">
    <div class="sec">
      <h2>Hesap Ekle</h2>
      <lbl>Kullanıcı adı / E-posta</lbl>
      <input id="aUser" placeholder="kullanici_adi">
      <lbl>Şifre</lbl>
      <input id="aPass" type="password" placeholder="••••••••">
      <lbl>Not (isteğe bağlı)</lbl>
      <input id="aNote" placeholder="Ana hesap...">
      <div class="row"><btn class="bp" style="flex:1;margin-top:6px" onclick="addAcc()">➕ Ekle</btn></div>
    </div>
    <div class="sec" style="flex:1">
      <h2>Kayıtlı Hesaplar</h2>
      <div id="accList"></div>
    </div>
  </div>

  <div class="main">
    <div class="tabs">
      <div class="tab on" onclick="tab('threads')">📋 Gruplar & DM</div>
      <div class="tab"    onclick="tab('send')">🚀 Gönderim</div>
      <div class="tab"    onclick="tab('log')">📡 Canlı Log</div>
    </div>

    <div class="pane on" id="p-threads">
      <div style="display:flex;align-items:center;gap:9px;margin-bottom:13px;flex-wrap:wrap">
        <select id="thrAcc" style="width:190px"><option value="">— Hesap seç —</option></select>
        <btn class="bp bs" onclick="fetchThreads()">🔄 Çek</btn>
        <span class="sc" id="selCnt">0 seçili</span>
      </div>
      <div id="thrList"></div>
    </div>

    <div class="pane" id="p-send">
      <h3 style="font-size:.85rem;color:#999;margin-bottom:9px">Kullanılacak Hesaplar</h3>
      <div id="sendAccs" style="display:flex;flex-wrap:wrap;gap:7px;margin-bottom:14px"></div>
      <lbl>Mesaj Havuzu <span style="color:#555">(her satır = 1 mesaj, döngüsel)</span></lbl>
      <textarea id="msgPool" placeholder="Merhaba!&#10;Nasılsın?&#10;Bugün müsait misin?"></textarea>
      <div class="sg">
        <div class="sb"><lbl>Min Bekleme (sn)</lbl><input id="dMin" type="number" value="5" min="1"></div>
        <div class="sb"><lbl>Max Bekleme (sn)</lbl><input id="dMax" type="number" value="15" min="1"></div>
        <div class="sb"><lbl>Typing Süresi (sn)</lbl><input id="tyS" type="number" value="3" min="0"></div>
        <div class="sb"><lbl>Tur Sayısı</lbl><input id="loop" type="number" value="1" min="1"></div>
      </div>
      <div class="row" style="margin-top:13px">
        <btn class="bp" style="flex:1;padding:11px" onclick="startSend()">🚀 Gönderimi Başlat</btn>
        <btn class="bd" style="padding:11px 18px" onclick="stopSend()">⏹ Durdur</btn>
      </div>
      <div style="margin-top:10px;padding:9px;background:#0f0f1a;border-radius:6px;font-size:.76rem;color:#666">
        <b style="color:#aaa">Seçili gruplar:</b> <span id="thrInfo">—</span>
      </div>
    </div>

    <div class="pane" id="p-log">
      <div style="display:flex;gap:7px;margin-bottom:9px">
        <btn class="bd bs" onclick="clearLog()">🗑 Temizle</btn>
        <span style="font-size:.72rem;color:#555;align-self:center" id="logCnt">0 satır</span>
      </div>
      <div id="logBox"></div>
    </div>
  </div>
</div>

<!-- 2FA modal -->
<div class="ov" id="m2fa">
  <div class="modal">
    <h3>🔐 2FA Doğrulaması</h3>
    <p id="m2faDesc">Lütfen doğrulama kodunu girin.</p>
    <lbl>Kod</lbl>
    <input id="tfaCode" type="text" placeholder="123456" maxlength="8" inputmode="numeric">
    <div class="row" style="margin-top:13px">
      <btn class="bp" style="flex:1" onclick="sub2FA()">Onayla</btn>
      <btn class="bd" style="padding:7px 14px" onclick="closeM('m2fa')">İptal</btn>
    </div>
  </div>
</div>

<!-- Checkpoint modal -->
<div class="ov" id="mChk">
  <div class="modal">
    <h3>⚠️ Güvenlik Doğrulaması</h3>
    <p>Instagram güvenlik kontrolü istedi. Instagram uygulamasını veya web sitesini açıp doğrulamayı tamamlayın, ardından aşağıdaki butona tıklayın.</p>
    <btn class="bg" style="width:100%;padding:9px" onclick="subChk()">✅ Tamamladım</btn>
    <btn class="bd bs" style="width:100%;margin-top:7px" onclick="closeM('mChk')">İptal</btn>
  </div>
</div>

<div id="toast"></div>

<script>
const socket = io();
const selIds = new Set();
let pending2FAUser = null, pendingChkUser = null, sending = false, logN = 0;

// ── Tab ──────────────────────────────────────────────────────────────
const tabNames = ['threads','send','log'];
function tab(name) {
  document.querySelectorAll('.tab').forEach((t,i)=>t.classList.toggle('on', tabNames[i]===name));
  document.querySelectorAll('.pane').forEach(p=>p.classList.toggle('on', p.id==='p-'+name));
  if (name==='send') renderSend();
}

// ── Toast ────────────────────────────────────────────────────────────
function toast(msg,type='ok'){
  const t=document.getElementById('toast');
  t.textContent=msg; t.className='show '+type;
  setTimeout(()=>t.className='',2600);
}

// ── Modal ────────────────────────────────────────────────────────────
function openM(id){document.getElementById(id).classList.add('open')}
function closeM(id){document.getElementById(id).classList.remove('open')}

// ── API ──────────────────────────────────────────────────────────────
async function api(method,url,body){
  const r=await fetch(url,{method,headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined});
  return r.json();
}

// ── Hesaplar ─────────────────────────────────────────────────────────
async function loadAccs(){
  const accs=await api('GET','/api/accounts');
  // Kart listesi
  const el=document.getElementById('accList');
  el.innerHTML=accs.length ? accs.map(a=>\`
    <div class="card">
      <div class="nm">\${a.username}</div>
      \${a.loggedIn?'<span class="badge bon">● GİRİŞ</span>':a.hasSession?'<span class="badge bses">OTURUM</span>':'<span class="badge boff">ÇIKIŞ</span>'}
      <btn class="bg bs" onclick="loginAcc('\${a.username}')">Giriş</btn>
      <btn class="bd bs" onclick="delAcc('\${a.username}')">✕</btn>
    </div>
  \`).join('') : '<div style="color:#555;font-size:.78rem">Hesap eklenmedi.</div>';
  // Thread hesap seçimi
  const sel=document.getElementById('thrAcc');
  const cur=sel.value;
  sel.innerHTML='<option value="">— Hesap seç —</option>'+
    accs.filter(a=>a.loggedIn).map(a=>\`<option value="\${a.username}">\${a.username}</option>\`).join('');
  if(cur) sel.value=cur;
  return accs;
}

async function addAcc(){
  const u=document.getElementById('aUser').value.trim();
  const p=document.getElementById('aPass').value;
  const n=document.getElementById('aNote').value.trim();
  if(!u||!p){toast('Kullanıcı adı ve şifre zorunlu','er');return}
  const r=await api('POST','/api/accounts',{username:u,password:p,note:n});
  if(r.error){toast(r.error,'er');return}
  document.getElementById('aUser').value='';
  document.getElementById('aPass').value='';
  document.getElementById('aNote').value='';
  toast('Hesap eklendi'); loadAccs();
}

async function delAcc(u){
  if(!confirm(u+' silinsin mi?'))return;
  await api('DELETE','/api/accounts/'+u);
  toast('Hesap silindi'); loadAccs();
}

async function loginAcc(u){
  toast(u+' için giriş yapılıyor…');
  const r=await api('POST','/api/login',{username:u});
  if(r.status==='ok'){toast(r.message);loadAccs()}
  else if(r.status==='2fa'){
    pending2FAUser=u;
    document.getElementById('m2faDesc').textContent=u+' için 2FA kodu girin:';
    document.getElementById('tfaCode').value='';
    openM('m2fa');
  } else if(r.status==='checkpoint'){
    pendingChkUser=u; openM('mChk');
  } else toast(r.error||'Hata','er');
}

async function sub2FA(){
  const code=document.getElementById('tfaCode').value.trim();
  if(!code){toast('Kod boş olamaz','er');return}
  const r=await api('POST','/api/2fa',{username:pending2FAUser,code});
  closeM('m2fa');
  r.status==='ok'?toast('Giriş başarılı',loadAccs()):toast(r.error||'Hata','er');
}

async function subChk(){
  const r=await api('POST','/api/checkpoint/'+pendingChkUser);
  closeM('mChk');
  r.status==='ok'?toast('Giriş başarılı',loadAccs()):toast(r.error||'Hata','er');
}

// ── Gruplar ──────────────────────────────────────────────────────────
async function fetchThreads(){
  const u=document.getElementById('thrAcc').value;
  if(!u){toast('Giriş yapmış bir hesap seçin','er');return}
  toast('Gruplar çekiliyor…');
  const threads=await api('GET','/api/threads/'+u);
  if(threads.error){toast(threads.error,'er');return}
  const el=document.getElementById('thrList');
  el.innerHTML=threads.length ? threads.map(t=>{
    const nm=(t.thread_title||t.thread_id).slice(0,52);
    const mt=t.users.slice(0,3).join(', ')+(t.users.length>3?' +'+( t.users.length-3):'');
    const chk=selIds.has(t.thread_id)?'checked':'';
    return \`<div class="ti\${selIds.has(t.thread_id)?' sel':''}" onclick="togThread('\${t.thread_id}',this)">
      <input type="checkbox" \${chk} onclick="event.stopPropagation();togThread('\${t.thread_id}',this.closest('.ti'))">
      <div><div class="tn">\${nm}</div><div class="tm">\${mt}</div></div>
      <span class="tm">\${t.is_group?'👥':'💬'}</span>
    </div>\`;
  }).join('') : '<div style="color:#555;font-size:.78rem">Konuşma bulunamadı.</div>';
  toast(threads.length+' konuşma yüklendi');
  updSelCnt();
}

function togThread(id,el){
  if(selIds.has(id)){selIds.delete(id);el.classList.remove('sel');el.querySelector('input').checked=false}
  else{selIds.add(id);el.classList.add('sel');el.querySelector('input').checked=true}
  updSelCnt();
}

function updSelCnt(){
  document.getElementById('selCnt').textContent=selIds.size+' seçili';
}

// ── Gönderim ─────────────────────────────────────────────────────────
async function renderSend(){
  const accs=await api('GET','/api/accounts');
  const box=document.getElementById('sendAccs');
  const on=accs.filter(a=>a.loggedIn);
  box.innerHTML=on.length ? on.map(a=>\`
    <label style="display:flex;align-items:center;gap:5px;background:#0f0f1a;padding:5px 11px;border-radius:6px;border:1px solid var(--b);cursor:pointer;font-size:.8rem">
      <input type="checkbox" name="sa" value="\${a.username}" checked style="width:auto;accent-color:var(--a)"> \${a.username}
    </label>
  \`).join('') : '<span style="color:#555;font-size:.8rem">Giriş yapmış hesap yok.</span>';
  document.getElementById('thrInfo').textContent=selIds.size ? selIds.size+' grup seçili' : 'Önce "Gruplar & DM" sekmesinden grup seçin';
}

function startSend(){
  if(sending){toast('Zaten çalışıyor','er');return}
  if(!selIds.size){toast('Grup seçilmedi','er');return}
  const msgs=document.getElementById('msgPool').value.split('\\n').map(l=>l.trim()).filter(Boolean);
  if(!msgs.length){toast('Mesaj havuzu boş','er');return}
  const accs=[...document.querySelectorAll('input[name=sa]:checked')].map(i=>i.value);
  if(!accs.length){toast('Hesap seçilmedi','er');return}
  sending=true; tab('log');
  addLog('info','── Gönderim başlatıldı ──');
  socket.emit('start_send',{
    accounts:accs, threadIds:[...selIds], messages:msgs,
    delayMin:  (+document.getElementById('dMin').value||5)*1000,
    delayMax:  (+document.getElementById('dMax').value||15)*1000,
    typingDuration:(+document.getElementById('tyS').value||3)*1000,
    loopCount: +document.getElementById('loop').value||1,
  });
}

function stopSend(){socket.emit('stop_send');sending=false}

// ── Log ───────────────────────────────────────────────────────────────
function addLog(type,text){
  const box=document.getElementById('logBox');
  const t=new Date().toLocaleTimeString('tr-TR');
  const ic={info:'ℹ',success:'✔',error:'✖',warn:'⚠',done:'★'}[type]||'·';
  const d=document.createElement('div');
  d.className='l'+type[0]; d.textContent=t+'  '+ic+'  '+text;
  box.appendChild(d); box.scrollTop=box.scrollHeight;
  document.getElementById('logCnt').textContent=++logN+' satır';
}
function clearLog(){document.getElementById('logBox').innerHTML='';logN=0;document.getElementById('logCnt').textContent='0 satır'}

socket.on('log',({type,text})=>{
  addLog(type,text);
  if(type==='done'){sending=false;toast('Gönderim tamamlandı!')}
});

// ── Başlangıç ─────────────────────────────────────────────────────────
loadAccs();
setInterval(loadAccs,12000);
</script>
</body>
</html>`;

app.get('/', (_, res) => res.type('html').send(HTML));

// ─── Başlat ───────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log('Çalışıyor → http://localhost:' + PORT));
