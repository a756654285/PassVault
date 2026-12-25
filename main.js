// PassVault 桌面壳：把本地 PassVault.html 作为单页应用加载，免安装、离线、本地
const { app, BrowserWindow, ipcMain, shell, Menu, Tray } = require('electron');
const path = require('path');
const fs = require('fs');
const cp = require('child_process');
const http = require('http');
const os = require('os');
const crypto = require('crypto');

// 软件内增量更新（检查/下载/校验/替换，白名单保护，不接触任何密码数据）
const updater = require('./updater.js');
updater.register();

/* 数据目录：绿色版优先放软件同级的「数据库」文件夹，便于备份/迁移；
   装到 Program Files 等无写权限位置时自动回退到 %APPDATA%\PassVault\数据库。
   不写死任何盘符、用户名或机器专属路径。*/
function appBaseDir(){
  return app.isPackaged ? path.dirname(app.getPath('exe')) : app.getAppPath();
}
function configDir(){
  const cands = [
    path.join(appBaseDir(), '数据库'),
    path.join(app.getPath('userData'), '数据库')
  ];
  for (const d of cands) {
    try { fs.mkdirSync(d, { recursive:true }); fs.accessSync(d, fs.constants.W_OK); return d; }
    catch (e) {}
  }
  return app.getPath('userData');
}
// 兼容早期版本：若程序目录上一层存在旧「数据库」文件夹且新目录无数据，则复制过来（只复制，绝不删原件）
function migrateLegacyData(){
  try {
    const legacy = path.resolve(appBaseDir(), '..', '数据库');
    const target = configDir();
    if (path.resolve(legacy) === path.resolve(target)) return;
    for (const f of ['autosave.vault', 'sync.json']) {
      const from = path.join(legacy, f), to = path.join(target, f);
      if (fs.existsSync(from) && !fs.existsSync(to)) fs.copyFileSync(from, to);
    }
  } catch (e) {}
}

// 云同步：读取同步配置（仅用于"忽略自签证书"开关），路径与数据库统一
{ try {
  const _c = JSON.parse(fs.readFileSync(path.join(configDir(), 'sync.json'), 'utf8'));
  if (_c && _c.insecure) app.commandLine.appendSwitch('ignore-certificate-errors');
} catch (e) {} }

// 跳转：http/https 交给系统默认浏览器；\\ 开头的共享文件夹路径交给 Windows 资源管理器
ipcMain.handle('open-external', async (e, url) => {
  try {
    const u = String(url || '').trim();
    if (/^https?:\/\//i.test(u)) { await shell.openExternal(u); return true; }
    if (/^\\\\.+/.test(u)) { const err = await shell.openPath(u); return !err; }   // UNC 共享路径
    return false;
  } catch (err) { return false; }
});

/* ================= 远程连接：Windows 远程桌面（mstsc / RDP）=================
 * 机制：生成一个临时 .rdp 文件，再用 cmdkey 把账号密码预置到 Windows 凭据管理器
 * （目标 TERMSRV/<地址>），mstsc 启动时即可免手工输入密码直接登录。
 * mstsc 退出后自动删除临时文件与预置凭据；cmdkey 不可用时退化为把密码写进
 * 临时 .rdp（退出即删），保证仍能自动登录。
 */
const MSTSC  = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'mstsc.exe');
const CMDKEY = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'cmdkey.exe');

function execFileP(file, args) {
  return new Promise(resolve => {
    cp.execFile(file, args, { windowsHide: true }, (err) => {
      resolve({ ok: !err, err: err ? String(err.message || err) : '' });
    });
  });
}
// RDP 文件里的密码是 UTF-16LE 十六进制
function rdpPasswordHex(pw) { return Buffer.from(String(pw || ''), 'utf16le').toString('hex').toUpperCase(); }
// 解析 主机:端口（RDP 默认 3389，端口为默认值时 full 只留主机）
function splitHostPort(host) {
  let h = String(host || '').trim(), port = '3389';
  const m = h.match(/^(.+?):(\d{1,5})$/);
  if (m) { h = m[1]; port = m[2]; }
  return { host: h, port, full: (port === '3389') ? h : (h + ':' + port) };
}
function buildRdpText(full, user, domain, pwHex) {
  const L = [
    'screen mode id:i:2', 'use multimon:i:0', 'desktopwidth:i:1920', 'desktopheight:i:1080',
    'session bpp:i:32', 'full address:s:' + full, 'compression:i:1', 'keyboardhook:i:2',
    'audiocapturemode:i:0', 'videoplaybackmode:i:1', 'connection type:i:7',
    'networkautodetect:i:1', 'bandwidthautodetect:i:1', 'displayconnectionbar:i:1',
    'disable wallpaper:i:0', 'allow font smoothing:i:1', 'allow desktop composition:i:1',
    'disable full window drag:i:0', 'disable menu anims:i:0', 'disable themes:i:0',
    'disable cursor setting:i:0', 'bitmapcachepersistenable:i:1',
    'redirectclipboard:i:1', 'redirectprinters:i:0', 'redirectcomports:i:0',
    'redirectsmartcards:i:0', 'autoreconnection enabled:i:1',
    'authentication level:i:0', 'prompt for credentials:i:0',
    'negotiate security layer:i:1', 'remoteapplicationmode:i:0',
    'alternate shell:s:', 'shell working directory:s:',
    'gatewayusagemethod:i:4', 'gatewaycredentialssource:i:4',
    'gatewayprofileusagemethod:i:0', 'promptcredentialonce:i:0',
    'use redirection server name:i:0'
  ];
  if (user) L.push('username:s:' + (domain ? (domain + '\\' + user) : user));
  if (pwHex) L.push('password 51:b:' + pwHex);
  return '\ufeff' + L.join('\r\n') + '\r\n';
}

ipcMain.handle('launch-rdp', async (e, opt) => {
  const hostRaw = String((opt && opt.host) || '').trim();
  const user    = String((opt && opt.username) || '').trim();
  const pass    = String((opt && opt.password) || '');
  const domain  = String((opt && opt.domain) || '').trim();
  if (!hostRaw) return { ok: false, error: '未填写主机地址' };
  const { full } = splitHostPort(hostRaw);
  const tmp = path.join(app.getPath('temp'),
    'passvault_rdp_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7) + '.rdp');
  const credTarget = 'TERMSRV/' + full;
  let stashed = false, done = false;
  const finish = () => {
    if (done) return; done = true;
    try { fs.unlinkSync(tmp); } catch (_) {}
    if (stashed) execFileP(CMDKEY, ['/delete:' + credTarget]);
  };
  try {
    fs.writeFileSync(tmp, buildRdpText(full, user, domain, ''), 'utf8');
    if (user) {
      const r = await execFileP(CMDKEY,
        ['/generic:' + credTarget, '/user:' + (domain ? (domain + '\\' + user) : user), '/pass:' + pass]);
      stashed = r.ok;
      if (!stashed) {   // cmdkey 失败：把密码写进临时 rdp，仍可自动登录
        fs.writeFileSync(tmp, buildRdpText(full, user, domain, rdpPasswordHex(pass)), 'utf8');
      }
    }
    const child = cp.spawn(MSTSC, [tmp], { stdio: 'ignore' });
    child.on('error', finish);
    child.on('exit', finish);
    setTimeout(() => { try { fs.unlinkSync(tmp); } catch (_) {} }, 600000);  // 兜底清临时文件
    return { ok: true, stashed };
  } catch (err) {
    finish();
    return { ok: false, error: String((err && err.message) || err) };
  }
});

/* ================= 远程连接：SSH 终端 =================
 * SSH 协议无法从命令行传入密码（安全限制），因此这里只负责把 ssh 命令
 * 写进一个新开的终端窗口，用户在该窗口里手动输入密码。
 */
ipcMain.handle('open-terminal', (e, cmd) => {
  try {
    const c = String(cmd || '').trim();
    if (!c) return { ok: false, error: '空命令' };
    // 直接拉起可见控制台窗口（GUI 进程下 detached 子进程自带新控制台，无需 start）
    const child = cp.spawn('cmd.exe', ['/k', c],
      { detached: true, stdio: 'ignore', windowsHide: false });
    child.unref();
    return { ok: true };
  } catch (err) { return { ok: false, error: String((err && err.message) || err) }; }
});

/* ================= 远程连接：交换机 / 网络设备终端（CRT 式）=================
 * 点击条目「远程」按钮 → 优先调用 SecureCRT（如已安装）直接跳转到目标设备会话；
 * 否则回退到 Windows Terminal / 系统 ssh·telnet 打开终端窗口，供手动操作。
 * 说明：SSH/Telnet 协议不允许在命令行传入密码（安全限制），
 *       故由用户在终端里手动输入密码——与 SecureCRT 行为一致。
 */
// 查找 SecureCRT：全部动态获取，不写死任何盘符/默认安装路径（避免公开仓库暴露本机路径）
function findSecureCRT(){
  // 1) PATH 环境变量中查找
  try {
    const p = cp.execSync('where SecureCRT.exe', { windowsHide: true }).toString().trim().split(/\r?\n/)[0];
    if (p && fs.existsSync(p)) return p;
  } catch (e) {}
  // 2) 注册表：卸载信息中的 InstallLocation / DisplayIcon（覆盖任意盘符的安装）
  const regKeys = [
    'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
    'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall',
    'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall'
  ];
  for (const hive of regKeys) {
    let subs = [];
    try {
      subs = cp.execSync('reg query "'+hive+'"', { windowsHide: true }).toString().split(/\r?\n/)
        .map(s=>s.trim()).filter(s=>s.startsWith('HKEY_'));
    } catch (e) { continue; }
    for (const sub of subs) {
      let props = '';
      try { props = cp.execSync('reg query "'+sub+'"', { windowsHide: true }).toString(); }
      catch (e) { continue; }
      // 仅处理显示名含 SecureCRT 的卸载项
      if (!/SecureCRT/i.test(props)) continue;
      const vals = [];
      const mLoc = props.match(/InstallLocation\s+REG_SZ\s+(.+)/i);
      const mIcon = props.match(/DisplayIcon\s+REG_SZ\s+(.+)/i);
      if (mLoc) vals.push(mLoc[1].trim());
      if (mIcon) vals.push(mIcon[1].trim().replace(/,.*$/, '').replace(/^"|"$/g, ''));
      for (const v of vals) {
        const exe = path.join(v, 'SecureCRT.exe');
        if (v && fs.existsSync(exe)) return exe;
        if (v && fs.existsSync(v) && /\.exe$/i.test(v)) return v;
      }
    }
  }
  return '';
}
function splitHostPort2(host, defPort){
  let h = String(host || '').trim(), port = String(defPort);
  const m = h.match(/^(.+?):(\d{1,5})$/); if (m) { h = m[1]; port = m[2]; }
  return { host: h, port };
}
ipcMain.handle('launch-term', (e, opt) => {
  try {
    const proto = String((opt && opt.proto) || 'ssh').toLowerCase();
    const hostRaw = String((opt && opt.host) || '').trim();
    const user = String((opt && opt.username) || '').trim();
    if (!hostRaw) return { ok: false, error: '未填写主机地址' };
    const defPort = proto === 'telnet' ? '23' : '22';
    const { host, port } = splitHostPort2(hostRaw, defPort);
    const crt = findSecureCRT();
    if (crt) {
      const args = [];
      if (proto === 'telnet') args.push('/TELNET'); else args.push('/SSH2');
      if (port && port !== defPort) args.push('/P', port);
      if (user) args.push('/L', user);
      args.push(host);
      const child = cp.spawn(crt, args, { detached: true, stdio: 'ignore', windowsHide: false });
      child.unref();
      return { ok: true, method: 'securecrt' };
    }
    // 回退 1：Windows Terminal
    let isWT = false;
    try { cp.execSync('where wt.exe', { windowsHide: true }); isWT = true; } catch (e) {}
    const cmd = proto === 'telnet'
      ? ('telnet ' + host + (port !== '23' ? ' ' + port : ''))
      : ('ssh ' + (user ? user + '@' : '') + host + (port !== '22' ? ' -p ' + port : ''));
    if (isWT) {
      const child = cp.spawn('wt.exe', ['cmd', '/k', cmd], { detached: true, stdio: 'ignore', windowsHide: false });
      child.unref();
      return { ok: true, method: 'wt' };
    }
    // 回退 2：cmd /k（系统自带 ssh/telnet）
    const child = cp.spawn('cmd.exe', ['/k', cmd],
      { detached: true, stdio: 'ignore', windowsHide: false });
    child.unref();
    return { ok: true, method: 'cmd' };
  } catch (err) { return { ok: false, error: String((err && err.message) || err) }; }
});

// 自动保存：加密保险库写到 configDir() 决定的目录，关掉再开自动恢复
function autosaveDir(){ return configDir(); }
function autosavePath() { return path.join(autosaveDir(), 'autosave.vault'); }
ipcMain.handle('autosave-write', (e, text) => { try { fs.writeFileSync(autosavePath(), text); } catch (e) {} });
ipcMain.handle('autosave-read', () => { try { return fs.readFileSync(autosavePath(), 'utf8'); } catch (e) { return null; } });
ipcMain.handle('autosave-clear', () => { try { fs.unlinkSync(autosavePath()); } catch (e) {} });

/* ================= 手机扫码同步：临时局域网密文服务 =================
 * 只提供当前保险库的加密 .vault JSON；主密码和明文从不进入主进程。
 * 服务默认 10 分钟后关闭，仅允许 RFC1918 / 链路本地地址访问，不写日志、不落盘。
 */
const PHONE_SYNC_TTL = 10 * 60 * 1000;
const phoneSync = { server:null, timer:null, payload:'', url:'', token:'', expiresAt:0, count:0 };

function normalizeIp(ip){
  return String(ip || '').replace(/^::ffff:/i, '').split('%')[0];
}
function isPrivateIpv4(ip){
  const s = normalizeIp(ip);
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const p = m.slice(1).map(Number);
  if (p.some(n => n < 0 || n > 255)) return false;
  if (p[0] === 10) return true;
  if (p[0] === 192 && p[1] === 168) return true;
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
  if (p[0] === 169 && p[1] === 254) return true;
  return false;
}
function lanIpv4Addresses(){
  const list = [];
  const ifs = os.networkInterfaces();
  for (const name of Object.keys(ifs || {})) {
    for (const it of (ifs[name] || [])) {
      if (it && it.family === 'IPv4' && !it.internal && isPrivateIpv4(it.address)) list.push(it.address);
    }
  }
  // 优先家庭路由器最常见的 192.168 网段，减少虚拟网卡抢到首选地址的情况。
  return list.sort((a, b) => {
    const rank = ip => ip.startsWith('192.168.') ? 0 : (ip.startsWith('10.') ? 1 : 2);
    return rank(a) - rank(b);
  });
}
function stopPhoneSync(){
  if (phoneSync.timer) { clearTimeout(phoneSync.timer); phoneSync.timer = null; }
  if (phoneSync.server) {
    try { phoneSync.server.close(); } catch (e) {}
    phoneSync.server = null;
  }
  phoneSync.payload = '';
  phoneSync.url = '';
  phoneSync.token = '';
  phoneSync.expiresAt = 0;
  phoneSync.count = 0;
}
function phoneSyncStatus(){
  return {
    ok: !!phoneSync.server,
    active: !!phoneSync.server,
    url: phoneSync.url,
    expiresAt: phoneSync.expiresAt,
    count: phoneSync.count
  };
}
function validateSyncPayload(text){
  let data;
  try { data = JSON.parse(String(text || '')); } catch (e) { throw new Error('同步数据格式错误'); }
  if (!data || data.app !== 'PassVault' || !data.kdf || !Array.isArray(data.entries))
    throw new Error('不是有效的 PassVault 加密备份');
  if (Buffer.byteLength(String(text), 'utf8') > 32 * 1024 * 1024)
    throw new Error('保险库数据过大，暂不支持扫码同步');
  return data;
}
function startPhoneSync(text){
  stopPhoneSync();
  let data;
  try { data = validateSyncPayload(text); }
  catch (e) { return { ok:false, active:false, error:e.message }; }
  const ips = lanIpv4Addresses();
  if (!ips.length) return { ok:false, active:false, error:'未找到可用的局域网 IPv4 地址，请确认电脑已连接 Wi-Fi 或网线' };

  const token = crypto.randomBytes(18).toString('base64url');
  const ip = ips[0];
  const payload = String(text);
  const server = http.createServer((req, res) => {
    const remote = normalizeIp(req.socket && req.socket.remoteAddress);
    if (!isPrivateIpv4(remote)) {
      res.writeHead(403, { 'Cache-Control':'no-store' });
      res.end('Forbidden');
      return;
    }
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }
    let pathname = '';
    try { pathname = new URL(req.url || '/', 'http://localhost').pathname; } catch (e) {}
    if (req.method !== 'GET' || pathname !== ('/s/' + token)) {
      res.writeHead(404, { 'Content-Type':'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }
    res.writeHead(200, { 'Content-Type':'application/json; charset=utf-8' });
    res.end(payload);
  });
  server.on('error', () => { stopPhoneSync(); });
  server.listen(0, '0.0.0.0', () => {
    const port = server.address().port;
    phoneSync.server = server;
    phoneSync.payload = payload;
    phoneSync.token = token;
    phoneSync.url = 'http://' + ip + ':' + port + '/s/' + token;
    phoneSync.expiresAt = Date.now() + PHONE_SYNC_TTL;
    phoneSync.count = data.entries.length;
    phoneSync.timer = setTimeout(() => stopPhoneSync(), PHONE_SYNC_TTL);
  });
  // 等监听完成后再返回，避免页面拿到空 URL。
  return new Promise(resolve => {
    server.once('listening', () => resolve(phoneSyncStatus()));
    server.once('error', () => resolve({ ok:false, active:false, error:'同步服务启动失败，请检查 Windows 防火墙设置' }));
  });
}
function updatePhoneSyncPayload(text){
  if (!phoneSync.server) return false;
  try {
    const data = validateSyncPayload(text);
    phoneSync.payload = String(text);
    phoneSync.count = data.entries.length;
    return true;
  } catch (e) { return false; }
}
ipcMain.handle('phone-sync-start', (e, text) => startPhoneSync(text));
ipcMain.handle('phone-sync-update', (e, text) => updatePhoneSyncPayload(text));
ipcMain.handle('phone-sync-stop', () => { stopPhoneSync(); return true; });
ipcMain.handle('phone-sync-status', () => phoneSyncStatus());

// 云同步配置（服务器地址 / 用户名 / token / 版本 / 忽略证书）本地持久化
function syncConfigPath() { return path.join(autosaveDir(), 'sync.json'); }
function readSyncConfig() { try { return JSON.parse(fs.readFileSync(syncConfigPath(), 'utf8')); } catch (e) { return {}; } }
function writeSyncConfig(obj) { try { fs.writeFileSync(syncConfigPath(), JSON.stringify(obj, null, 2)); } catch (e) {} }
ipcMain.handle('sync-config-read', () => readSyncConfig());
ipcMain.handle('sync-config-write', (e, obj) => { writeSyncConfig(obj); return true; });

// 内置默认同步服务器：开发者将 {"server":"http(s)://地址:端口"} 写入软件目录的
// sync.default.json，最终用户打开即可直接连接，无需手动填写服务器地址。
function defaultSyncServer(){
  for (const base of [__dirname, path.dirname(app.getPath('exe'))]) {
    try {
      const p = path.join(base, 'sync.default.json');
      if (fs.existsSync(p)) { const j = JSON.parse(fs.readFileSync(p, 'utf8')); if (j && j.server) return j.server; }
    } catch (e) {}
  }
  return '';
}
ipcMain.handle('get-default-sync', () => ({ server: defaultSyncServer() }));

/* ================= 自动登录：受控窗口内填入账号密码 =================
 * 安全边界：
 *  - 凭据只由渲染进程经 IPC 传入主进程内存，不写文件/日志/剪贴板，不拼进 URL；
 *  - 登录窗口 nodeIntegration=false、contextIsolation=true、sandbox=true，
 *    并使用独立内存会话，与目标网站和保险库主窗口彻底隔离；
 *  - 只填不点"登录"，最后一步由用户本人确认，避免误提交。
 */
function buildAutofillScript(user, pass) {
  const u = JSON.stringify(String(user || ''));
  const p = JSON.stringify(String(pass || ''));
  // 登录框常由前端延迟渲染（用户点"登录"后才出现），因此注入一次 MutationObserver
  // 持续监听，出现密码框即填入；同时兼容非标准 type 的自定义密码输入控件。
  return `(function(){
    function visible(el){ try{ var s=getComputedStyle(el);
      return s.display!=='none' && s.visibility!=='hidden' && el.getClientRects().length>0; }catch(e){ return true; } }
    function setValue(el, v){
      if(!el) return false;
      try{
        var proto = el.tagName==='TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        var setter = Object.getOwnPropertyDescriptor(proto,'value');
        if(setter && setter.set) setter.set.call(el, v); else el.value = v;
      }catch(e){ el.value = v; }
      try{
        el.dispatchEvent(new Event('input',{bubbles:true}));
        el.dispatchEvent(new Event('change',{bubbles:true}));
        el.dispatchEvent(new KeyboardEvent('keyup',{bubbles:true, key:'Enter'}));
      }catch(e){}
      return true;
    }
    function query(sel){
      try{ return Array.prototype.slice.call(document.querySelectorAll(sel)).filter(visible); }catch(e){ return []; }
    }
    function findPass(){
      var sels=['input[type=password]','input[autocomplete~="current-password"]',
                'input[name*="pass" i]','input[id*="pass" i]',
                'input[placeholder*="密码"]','input[placeholder*="password" i]'];
      for(var i=0;i<sels.length;i++){ var l=query(sels[i]); if(l.length) return l[0]; }
      var cands=query('input[type=text],input:not([type])').filter(function(x){
        return /pass|pwd|密码/i.test([x.name,x.id,x.placeholder,x.className].join(' '));
      });
      return cands[0] || null;
    }
    function findAcc(pw){
      var scope = pw.form || (pw.closest ? pw.closest('form') : null) || document;
      var re=/user|account|login|email|mail|phone|tel|username|zhanghao|用户名|账号|手机号|邮箱/i;
      function pick(root){
        var all=query('input').filter(function(x){
          return x!==pw && x.type!=='password' && x.type!=='hidden' && x.type!=='submit' &&
                 x.type!=='button' && x.type!=='checkbox' && x.type!=='radio';
        });
        var a=all.filter(function(x){ return re.test([x.name,x.id,x.placeholder,x.autocomplete,x.className].join(' ')); })[0];
        if(a) return a;
        a=all.filter(function(x){ return /^(text|email|tel)$/.test(x.type); })[0];
        return a || all[0] || null;
      }
      var acc=pick(scope);
      if(!acc && scope!==document) acc=pick(document);
      if(!acc){
        var inputs=query('input').filter(function(x){ return /^(text|email|tel)$/.test(x.type); });
        for(var j=inputs.length-1;j>=0;j--){ if(inputs[j].compareDocumentPosition(pw)&4){ acc=inputs[j]; break; } }
      }
      return acc;
    }
    function attempt(){
      var pw=findPass();
      if(!pw) return {ok:false, reason:'no-password-field'};
      if(pw.value && pw.value.length) return {ok:true, reason:'already-filled'};
      var acc=findAcc(pw);
      var fu=acc ? setValue(acc, ${u}) : false;
      var fp=setValue(pw, ${p});
      try{
        if(fp && window.__pvAutoObserver){
          window.__pvAutoObserver.disconnect(); window.__pvAutoObserver=null;
          document.title='✅ 已自动填入 · 请自行点击登录';
        }
      }catch(e){}
      return {ok:fp, filledUser:fu, reason:fp?'filled':'fill-failed'};
    }
    var r=attempt();
    if(r.ok) return r;
    if(!window.__pvAutoObserver && typeof MutationObserver!=='undefined'){
      window.__pvAutoObserver=new MutationObserver(function(){ attempt(); });
      try{
        window.__pvAutoObserver.observe(document.documentElement||document,
          {childList:true,subtree:true,attributes:true,attributeFilter:['type','class','style','placeholder']});
        setTimeout(function(){ try{ if(window.__pvAutoObserver){ window.__pvAutoObserver.disconnect(); window.__pvAutoObserver=null; } }catch(e){} }, 300000);
      }catch(e){}
    }
    return r;
  })()`;
}

ipcMain.handle('autofill-login', async (e, opt) => {
  let url = '', user = '', pass = '';
  try {
    url  = String((opt && opt.url) || '').trim();
    user = String((opt && opt.username) || '');
    pass = String((opt && opt.password) || '');
  } catch (err) {}
  if (!/^https?:\/\//i.test(url)) return { ok:false, msg:'仅支持 http/https 网址' };
  if (!pass) return { ok:false, msg:'该条目没有密码，无法自动填充' };

  try {
    const win = new BrowserWindow({
      width: 1080, height: 780,
      title: 'PassVault 自动登录 · 正在填入',
      backgroundColor: '#ffffff',
      webPreferences: {
        nodeIntegration: false,
        contextIsolation: true,
        sandbox: true,
        webSecurity: true,
        partition: 'pv-autologin-temp'   // 非 persist: → 内存会话，关闭即清空 Cookie
      }
    });
    win.removeMenu();

    let round = 0;
    const fillFrame = async (frame) => {
      if (!frame || win.isDestroyed()) return;
      try {
        const r = await frame.executeJavaScript(buildAutofillScript(user, pass));
        if (r && r.ok) win.setTitle('PassVault 自动登录 · 已填入（请自行确认登录）');
      } catch (err) {}
    };
    const fillAll = async () => {
      if (win.isDestroyed()) return;
      try {
        const root = win.webContents.mainFrame;
        const frames = (root && root.framesInSubtree) ? root.framesInSubtree : [root];
        for (const f of frames) await fillFrame(f);
      } catch (err) { await fillFrame(win.webContents.mainFrame); }
    };
    win.webContents.on('did-finish-load', () => {
      round = 0;
      setTimeout(async () => {
        const doRound = async () => {
          if (win.isDestroyed()) return;
          await fillAll();
          round++;
          if (round < 6) setTimeout(doRound, 800);   // 兼容 SPA/延迟渲染的登录页（页面内还有 MutationObserver 持续监听）
        };
        doRound();
      }, 400);
    });
    // 伪装 UA 为新版 Chrome：部分网银/企业登录页检测 Electron 标识会拒绝加载并提示"浏览器版本过低"
    try {
      win.webContents.setUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36');
    } catch (err) {}
    win.loadURL(url);
    return { ok:true };
  } catch (err) {
    return { ok:false, msg:'打开登录窗口失败：' + String((err && err.message) || err) };
  }
});

/* ================= 关闭行为：点右上角 X 时询问「最小化到托盘」还是「退出」=================
 * isQuitting 标记真退出，避免退出时再被 close 拦截形成死循环。
 * 最小化到托盘后：单击/双击托盘图标恢复窗口，右键菜单可显示或退出。
 */
let isQuitting = false;
let tray = null;

function createTray(win) {
  if (tray) return tray;
  const icon = path.join(__dirname, 'tray.ico');
  tray = new Tray(fs.existsSync(icon) ? icon : path.join(__dirname, 'app', 'tray.ico'));
  tray.setToolTip('PassVault · 密码保险库');
  const show = () => { if (win && !win.isDestroyed()) { win.show(); win.focus(); } };
  const quit = () => { isQuitting = true; app.quit(); };
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: '显示主窗口', click: show },
    { type: 'separator' },
    { label: '退出 PassVault', click: quit }
  ]));
  tray.on('click', show);        // 单击托盘图标恢复窗口
  tray.on('double-click', show); // 双击也恢复
  return tray;
}

function handleWindowClose(win, e) {
  if (isQuitting) return;        // 真退出流程，不拦截
  e.preventDefault();            // 拦住默认关闭
  // 让页面弹出主题化的关闭确认框（与软件深色风格一致）
  try { win.webContents.send('close-ask'); }
  catch (err) { isQuitting = true; app.quit(); }  // 页面未就绪时的兜底：直接退出
}

// 用户在主题弹窗里做出选择后回传：0 最小化到托盘 / 1 退出 / 2 取消
ipcMain.handle('close-choice', (e, choice) => {
  const win = BrowserWindow.fromWebContents(e.sender);
  if (choice === 0) { if (win) { createTray(win); win.hide(); } }
  else if (choice === 1) { isQuitting = true; app.quit(); }
  // choice === 2 取消：页面自己关掉弹窗即可，窗口保持打开
  return true;
});

function createWindow() {
  const win = new BrowserWindow({
    width: 1180,
    height: 820,
    minWidth: 860,
    minHeight: 600,
    title: 'PassVault · 密码保险库',
    backgroundColor: '#0a0e0a',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false
    }
  });

  // 隐藏菜单栏（保持简洁黑客风）
  win.removeMenu();

  // 加载本地页面（asar 内 / 文件内均可，file:// 视为 secure context，Web Crypto 正常）
  win.loadFile(path.join(__dirname, 'app', 'PassVault.html'));

  // 只允许本地导航，杜绝任何外链跳走
  win.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('file://')) event.preventDefault();
  });
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));

  // 让下载（导出保险库 / 分享文件）落到原生下载目录
  win.webContents.session.on('will-download', (event, item) => {
    const fallback = path.join(app.getPath('downloads'), item.getFilename());
    if (!item.getFilename()) item.setSavePath(fallback);
  });

  // 点右上角 X：询问最小化到托盘 / 退出软件
  win.on('close', (e) => handleWindowClose(win, e));

  // 托盘图标随主窗口创建，点右下角图标即可恢复
  createTray(win);
}

app.whenReady().then(() => {
  migrateLegacyData();   // 旧路径数据一次性搬迁（只复制，不删原件）
  createWindow();
  app.on('activate', () => {
    const wins = BrowserWindow.getAllWindows();
    if (wins.length) { wins[0].show(); wins[0].focus(); }
    else createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

// 真正退出时销毁托盘图标，避免系统托盘残留
app.on('before-quit', () => {
  isQuitting = true;
  stopPhoneSync();
  if (tray) { try { tray.destroy(); } catch (e) {} tray = null; }
});
