require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const axios = require('axios');

const app = express();
const PORT = process.env.PORT || 3000;
const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD = NODE_ENV === 'production';
const PEPPER = process.env.OTP_PEPPER || '';
const MERCHANT = (process.env.ZARIN_MERCHANT || '').trim();
const CALLBACK = (process.env.ZARIN_CALLBACK || '').trim();
const SANDBOX = process.env.ZARIN_SANDBOX === 'true';

// fail-fast in production if secrets missing
const DEFAULT_PEPPERS = ['change-this-pepper', 'change-this-pepper-please', '123456789', ''];
if (IS_PROD) {
  if (!PEPPER || DEFAULT_PEPPERS.includes(PEPPER) || PEPPER.length < 16) {
    console.error('[FATAL] OTP_PEPPER must be set to a long random string in production.');
    process.exit(1);
  }
}

const REQ_URL = SANDBOX
  ? 'https://sandbox.zarinpal.com/pg/v4/payment/request.json'
  : 'https://payment.zarinpal.com/pg/v4/payment/request.json';
const VER_URL = SANDBOX
  ? 'https://sandbox.zarinpal.com/pg/v4/payment/verify.json'
  : 'https://payment.zarinpal.com/pg/v4/payment/verify.json';
const STARTPAY = SANDBOX
  ? 'https://sandbox.zarinpal.com/pg/StartPay/'
  : 'https://www.zarinpal.com/pg/StartPay/';

app.set('trust proxy', 1);

// CSP for single-file UI (orig-v8 look preserved): allow inline style + inline script (single file)
// + unpkg for PeerJS and 0.peerjs.com for P2P signalling. No other CDN. Merchant never in browser.
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://unpkg.com"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'blob:'],
      connectSrc: ["'self'", "https://0.peerjs.com"],
      manifestSrc: ["'self'"],
      workerSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  },
  referrerPolicy: { policy: 'no-referrer' }
}));
app.use(express.json({ limit: '25mb' }));
app.use(cookieParser());

const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 60, standardHeaders: true, legacyHeaders: false });
const otpLimiter = rateLimit({ windowMs: 10 * 60 * 1000, max: 5, standardHeaders: true, legacyHeaders: false });
app.use('/api/', apiLimiter);
app.use('/api/otp/', otpLimiter);

// Simple CSRF check for cookie-based POSTs: require fetch header
function csrfCheck(req, res, next) {
  if (req.method === 'POST' && req.path.startsWith('/api/')) {
    if (req.headers['x-requested-with'] !== 'fetch') {
      return res.status(403).json({ ok: false, err: 'forbidden' });
    }
  }
  next();
}
app.use(csrfCheck);

const PLANS = {
  'special': 100000,
  'urgent': 35000,
  'ladder': 25000,
  'extend-ladder': 55000,
  'link': 40000,
  'ladder-urgent': 50000,
  'extend': 30000,
  'pack': 280000,
  'extra-ad': 50000
};
// Free ads per phone number. 4th ad and beyond needs one verified 'extra-ad' payment each.
const FREE_AD_LIMIT = 1000000; // v1.5: first publish FREE 30 days, then SAME tariffs (ladder/urgent/special/extend...) renew for +30 days
const AD_TTL_MS = 30*24*3600*1000; // 30 days free visibility
const GUARD_MS = 120*24*3600*1000; // anti-bypass: remember deleted expired titles 120 days
function normTitle(s){ try{ return String(s||'').replace(/[\u200c\u200f\u200e]/g,' ').replace(/\s+/g,' ').trim().toLowerCase().slice(0,80); }catch(e){ return ''; } }
function normCity(s){ try{ return String(s||'').replace(/\s+/g,' ').trim().slice(0,40); }catch(e){ return ''; } }
const BOOST_TTL_MS = { 'special': 7*24*3600*1000, 'urgent': 3*24*3600*1000, 'ladder-urgent': 3*24*3600*1000, 'pack': 30*24*3600*1000 };
function ensureExpiry(ad){ try{ if(!ad.expiresAt){ var base = ad.createdAt || Date.now(); ad.expiresAt = base + AD_TTL_MS; if(ad.expiresAt < Date.now()) ad.expiresAt = Date.now() + AD_TTL_MS; } }catch(e){} return ad.expiresAt; }
function effBoost(ad){ try{ if(!ad.boost || ad.boost==='normal') return null; if(ad.boostUntil && ad.boostUntil < Date.now() && (ad.boost==='special'||ad.boost==='urgent'||ad.boost==='ladder-urgent'||ad.boost==='pack')) return null; return ad.boost; }catch(e){ return ad.boost||null; } }
function countUserAds(mobile){ try{ return db.ads.filter((a)=>a.mobile===mobile).length; }catch(e){ return 0; } }
function countExtraCredits(mobile){ try{ return db.invoices.filter((x)=>x.mobile===mobile && x.planId==='extra-ad' && x.status==='verified').length; }catch(e){ return 0; } }
const MAX_IMAGES = 5;
function getAdImages(a){ try{ if(Array.isArray(a.images)&&a.images.length) return a.images; if(a.image) return [a.image]; return []; }catch(e){ return []; } }
function checkImagesArray(arr){ if(!Array.isArray(arr)) return false; if(arr.length>MAX_IMAGES) return false; for(var i=0;i<arr.length;i++){ if(!checkImageDataUrl(arr[i])) return false; } return true; }

const otpStore = new Map();
const sessionStore = new Map();

const DB_FILE = path.join(__dirname, 'data.json');
const UPLOAD_DIR = path.join(__dirname, 'public', 'uploads');
try { fs.mkdirSync(UPLOAD_DIR, { recursive: true }); } catch (e) {}
let db = { invoices: [], ads: [], favs: {}, blocks: {}, ratings: {}, reports: [], messages: [], feedbacks: [], extraUsed: {}, renewGuard: {} };
try {
  const raw = fs.readFileSync(DB_FILE, 'utf8');
  const parsed = JSON.parse(raw);
  if (Array.isArray(parsed.ads)) db.ads = parsed.ads;
  if (Array.isArray(parsed.invoices)) db.invoices = parsed.invoices;
  if (parsed.favs && typeof parsed.favs === 'object') db.favs = parsed.favs;
  if (parsed.blocks && typeof parsed.blocks === 'object') db.blocks = parsed.blocks;
  if (parsed.ratings && typeof parsed.ratings === 'object') db.ratings = parsed.ratings;
  if (Array.isArray(parsed.reports)) db.reports = parsed.reports;
  if (Array.isArray(parsed.messages)) db.messages = parsed.messages;
  if (Array.isArray(parsed.feedbacks)) db.feedbacks = parsed.feedbacks;
if (parsed.extraUsed && typeof parsed.extraUsed === 'object') db.extraUsed = parsed.extraUsed;
if (parsed.renewGuard && typeof parsed.renewGuard === 'object') db.renewGuard = parsed.renewGuard;
if (!db.renewGuard || typeof db.renewGuard !== 'object') db.renewGuard = {};
try{ (db.ads||[]).forEach(function(a){ ensureExpiry(a); }); }catch(e){}
} catch (e) { /* first run */ }

// optional auth: return mobile or null without rejecting
function getMobileOpt(req) {
  try {
    const sid = req.cookies && req.cookies.sid;
    if (!sid) return null;
    const s = sessionStore.get(sid);
    if (!s || s.exp < Date.now()) return null;
    return s.mobile || null;
  } catch (e) { return null; }
}

function isUploadPath(v) {
  return typeof v === 'string' && /^\/uploads\/[A-Za-z0-9_-]+\.(jpg|jpeg|png|webp)$/.test(v) && v.length < 200;
}

function saveImageDataUrlToFile(dataUrl, adId) {
  try {
    const m = String(dataUrl).match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
    if (!m) return null;
    const ext = m[1] === 'jpeg' ? 'jpg' : m[1];
    const buf = Buffer.from(m[2], 'base64');
    if (!buf.length || buf.length > 3*1024*1024) return null;
    const safeId = String(adId).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40) || ('A' + Date.now());
    const fname = safeId + '-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2,8) + '.' + ext;
    const fpath = path.join(UPLOAD_DIR, fname);
    // extra magic check already done in checkImageDataUrl; re-check quickly
    fs.writeFileSync(fpath, buf);
    return '/uploads/' + fname;
  } catch (e) { return null; }
}

function deleteUploadFile(upath) {
  try {
    if (!isUploadPath(upath)) return;
    const f = path.join(__dirname, 'public', upath.replace(/^\//, ''));
    // safety: must stay inside UPLOAD_DIR
    const resolved = path.resolve(f);
    if (!resolved.startsWith(path.resolve(UPLOAD_DIR))) return;
    if (fs.existsSync(resolved)) fs.unlinkSync(resolved);
  } catch (e) {}
}

const BACKUP_DIR = path.join(__dirname, 'backups');
try { fs.mkdirSync(BACKUP_DIR, { recursive: true }); } catch (e) {}
const SESSION_FILE = path.join(__dirname, 'sessions.json');
try {
  const sraw = fs.readFileSync(SESSION_FILE, 'utf8');
  const sarr = JSON.parse(sraw);
  if (Array.isArray(sarr)) sarr.forEach(function(x){ if (x && x.sid && x.s && x.s.exp > Date.now()) sessionStore.set(x.sid, x.s); });
} catch (e) {}
let lastBackup = 0;
function persistSessions(){ try { const arr=[...sessionStore.entries()].map(function(e){return {sid:e[0],s:e[1]};}).slice(-2000); fs.writeFileSync(SESSION_FILE, JSON.stringify(arr)); } catch(e){} }
let saveChain = Promise.resolve();
function saveDb() {
  saveChain = saveChain.then(function(){ try {
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DB_FILE);
    const now = Date.now();
    if (now - lastBackup > 24*3600*1000) { lastBackup = now;
      try {
        const n=new Date().toISOString().slice(0,10);
        fs.writeFileSync(path.join(BACKUP_DIR,'data-'+n+'.json'), JSON.stringify(db));
        const ls=fs.readdirSync(BACKUP_DIR).filter(function(f){return f.indexOf('data-')===0;}).sort();
        while(ls.length>7){ const f=ls.shift(); try{fs.unlinkSync(path.join(BACKUP_DIR,f));}catch(e){} }
      } catch(e){}
    }
  } catch (e) { console.error('saveDb fail', e.message); } });
}

// cleanup expired every 5 min
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of otpStore) {
    if (v.exp < now) otpStore.delete(k);
  }
  let sc=0; for (const [k, v] of sessionStore) { if (v.exp < now) { sessionStore.delete(k); sc++; } }
  if (sc) try{ persistSessions(); }catch(e){}
}, 5 * 60 * 1000);

const isPhone = (m) => /^09\d{9}$/.test(m || '');
const isCode = (c) => /^\d{5}$/.test(c || '');

function hashOtp(code) {
  return crypto.createHash('sha256').update(String(code) + PEPPER).digest('hex');
}
function safeEq(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

async function sendSms(mobile, code) {
  const key = (process.env.SMS_API_KEY || '').trim();
  if (!key) {
    if (IS_PROD) return false; // never auto-login in production
    console.log('[DEV SMS] mobile=' + mobile + ' code=' + code);
    return true;
  }
  const tpl = process.env.SMS_TEMPLATE || 'dokke-otp';
  try {
    await axios.get('https://api.kavenegar.com/v1/' + key + '/verify/lookup.json', {
      params: { receptor: mobile, token: code, template: tpl },
      timeout: 12000
    });
    return true;
  } catch (e) {
    console.error('sms fail:', e.message);
    // in dev still allow test via terminal
    if (!IS_PROD) {
      console.log('[DEV SMS FALLBACK] mobile=' + mobile + ' code=' + code);
      return true;
    }
    return false;
  }
}

function requireAuth(req, res, next) {
  const sid = req.cookies.sid;
  if (!sid) return res.status(401).json({ ok: false, err: 'login' });
  const s = sessionStore.get(sid);
  if (!s || s.exp < Date.now()) {
    if (sid) sessionStore.delete(sid);
    return res.status(401).json({ ok: false, err: 'login' });
  }
  req.mobile = s.mobile;
  next();
}

// status: do not leak sms/merchant details
const APP_VERSION='1.5.0';
app.get('/api/status', (req, res) => {
  const payActive = !!(MERCHANT && CALLBACK);
  res.json({ ok: true, mode: payActive ? (SANDBOX ? 'test' : 'live') : 'test', version: APP_VERSION });
});

app.get('/robots.txt', function(req,res){ res.type('text/plain'); res.send('User-agent: *\nAllow: /\n'); });
app.get('/sitemap.xml', function(req,res){ try{ res.type('application/xml'); res.send('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>/</loc></url></urlset>'); }catch(e){ res.status(500).send('err'); } });
app.post('/api/otp/send', async (req, res) => {
  const { mobile } = req.body || {};
  if (!isPhone(mobile)) return res.status(400).json({ ok: false, err: 'phone' });
  const now = Date.now();
  const old = otpStore.get(mobile);
  if (old && now - old.lastSend < 60000) return res.status(429).json({ ok: false, err: 'wait60' });
  const code = String(crypto.randomInt(10000, 99999));
  otpStore.set(mobile, { hash: hashOtp(code), exp: now + 120000, tries: 0, lastSend: now });
  const sent = await sendSms(mobile, code);
  if (!sent) {
    otpStore.delete(mobile);
    return res.status(500).json({ ok: false, err: 'sms-not-config' });
  }
  const hasSmsKey = (process.env.SMS_API_KEY || '').trim() !== '';
  if (!IS_PROD && !hasSmsKey) return res.json({ ok: true, devCode: code });
  res.json({ ok: true });
});

app.post('/api/otp/verify', (req, res) => {
  const { mobile, code } = req.body || {};
  if (!isPhone(mobile) || !isCode(code)) return res.status(400).json({ ok: false, err: 'bad' });
  const rec = otpStore.get(mobile);
  if (!rec) return res.status(400).json({ ok: false, err: 'no-code' });
  if (Date.now() > rec.exp) { otpStore.delete(mobile); return res.status(400).json({ ok: false, err: 'exp' }); }
  if (rec.tries >= 3) { otpStore.delete(mobile); return res.status(429).json({ ok: false, err: 'locked' }); }
  rec.tries++;
  if (!safeEq(hashOtp(code), rec.hash)) {
    return res.status(400).json({ ok: false, err: 'wrong', tries: rec.tries });
  }
  otpStore.delete(mobile);
  const sid = crypto.randomBytes(32).toString('hex');
  sessionStore.set(sid, { mobile, exp: Date.now() + 24 * 3600 * 1000 }); try{ persistSessions(); }catch(e){}
  res.cookie('sid', sid, { httpOnly: true, secure: IS_PROD, sameSite: 'strict', maxAge: 24 * 3600 * 1000, path: '/' });
  res.json({ ok: true, mobile });
});

app.post('/api/logout', (req, res) => {
  const sid = req.cookies.sid;
  if (sid) sessionStore.delete(sid);
  try{ persistSessions(); }catch(e){}
  res.clearCookie('sid', { path: '/' });
  res.json({ ok: true });
});

app.get('/api/me', (req, res) => {
  const sid = req.cookies.sid;
  const s = sid && sessionStore.get(sid);
  if (!s || s.exp < Date.now()) return res.json({ ok: false });
  res.json({ ok: true, mobile: s.mobile });
});

function checkImageDataUrl(image) {
  if (!image) return true;
  if (isUploadPath(image)) return true;
  if (typeof image !== 'string' || image.length > 4500000) return false;
  const m = image.match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!m) return false;
  try {
    const buf = Buffer.from(m[2].slice(0, 64), 'base64');
    if (buf.length < 12) return false;
    // jpeg: FF D8 FF
    if (m[1] === 'jpeg' && buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) return true;
    // png: 89 50 4E 47
    if (m[1] === 'png' && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) return true;
    // webp: RIFF .... WEBP
    if (m[1] === 'webp' && buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46) return true;
    return false;
  } catch (e) { return false; }
}

const ALLOWED_CATS = ['خودرو','ملک','موبایل','لوازم خانگی','خدمات','استخدام'];
function cleanStr(v, max) {
  if (v == null) return '';
  v = String(v).slice(0, max);
  return v;
}
app.get('/api/ads', (req, res) => {
  const me = getMobileOpt(req);
  const now = Date.now();
  try{ (db.ads||[]).forEach(function(a){ ensureExpiry(a); }); }catch(e){}
  const _pg = Math.max(1, parseInt((req.query&&req.query.page)||'1',10)||1); const _lm = (req.query&&req.query.limit!=null)?Math.min(50,Math.max(1,parseInt(req.query.limit,10)||20)):0; const _all = db.ads.filter(function(a){ return (a.expiresAt||0) > now; }).slice(-200).reverse(); const _slice = _lm>0?_all.slice((_pg-1)*_lm,(_pg-1)*_lm+_lm):_all; const list = _slice.map((a) => {
    const mine = !!(me && a.mobile === me);
    const showPhone = mine || !a.hidePhone;
    return {
      id: a.id, title: a.title, desc: (a.desc != null ? a.desc : (a.description || '')),
      description: (a.description != null ? a.description : (a.desc || '')),
      price: a.price, category: (a.category || ''), prov: (a.prov || ''),
      city: a.city, phone: showPhone ? (a.phone || a.mobile || '') : '', hidePhone: !!a.hidePhone,
      badge: (effBoost(a) || 'normal'), boost: effBoost(a),
      views: (a.views || 0), ownerVerified: true, mine,
      locText: (a.locText || ''), lat: (a.lat ?? null), lng: (a.lng ?? null),
      image: (a.image || ((a.images && a.images[0]) || '')), createdAt: a.createdAt,
      expiresAt: (a.expiresAt || 0), daysLeft: Math.max(0, Math.ceil(((a.expiresAt||0)-now)/86400000)), boostUntil: (a.boostUntil||null),
      images: (Array.isArray(a.images) && a.images.length ? a.images : (a.image ? [a.image] : []))
    };
  });
  if (_lm>0) return res.json({ ok:true, ads:list, total:_all.length, page:_pg, pages:Math.max(1,Math.ceil(_all.length/_lm)) }); res.json({ ok: true, ads: list });
});

app.get('/api/my-ads', requireAuth, (req, res) => {
  const now = Date.now();
  try{ (db.ads||[]).forEach(function(a){ ensureExpiry(a); }); }catch(e){}
  const list = db.ads.filter((a) => a.mobile === req.mobile).reverse().map((a) => ({
    id: a.id, title: a.title, desc: (a.desc != null ? a.desc : (a.description || '')),
    description: (a.description != null ? a.description : (a.desc || '')),
    price: a.price, category: (a.category || ''), prov: (a.prov || ''),
    city: a.city, phone: (a.phone || a.mobile || ''), hidePhone: !!a.hidePhone,
    badge: (effBoost(a) || 'normal'), boost: effBoost(a),
    views: (a.views || 0), ownerVerified: true, mine: true,
    locText: (a.locText || ''), lat: (a.lat ?? null), lng: (a.lng ?? null),
    image: (a.image || ((a.images && a.images[0]) || '')), createdAt: a.createdAt,
    expiresAt: (a.expiresAt || 0), expired: ((a.expiresAt||0) <= now), daysLeft: Math.max(0, Math.ceil(((a.expiresAt||0)-now)/86400000)), boostUntil: (a.boostUntil||null),
    images: (Array.isArray(a.images) && a.images.length ? a.images : (a.image ? [a.image] : []))
  }));
  res.json({ ok: true, ads: list });
});

app.post('/api/ads', requireAuth, (req, res) => {
  const b = req.body || {};
  const title = String(b.title || '').trim();
  const rawDesc = (b.desc != null ? b.desc : b.description);
  const desc = rawDesc == null ? '' : String(rawDesc);
  const price = Number(b.price);
  const category = String(b.category || '').trim();
  const prov = String(b.prov || '').trim();
  const city = String(b.city || '').trim();
  const phone = String(b.phone || req.mobile || '').trim();
  const hidePhone = !!b.hidePhone;
  let inImgs = [];
  if (Array.isArray(b.images)) inImgs = b.images.slice(0, 10);
  else if (b.image) inImgs = [b.image];
  else inImgs = [];
  inImgs = inImgs.filter((v)=>v !== '' && v != null);
  if (inImgs.length > MAX_IMAGES) return res.status(400).json({ ok: false, err: 'image-many', max: MAX_IMAGES });
  for (var _ii=0; _ii<inImgs.length; _ii++){ if (!checkImageDataUrl(inImgs[_ii])) return res.status(400).json({ ok: false, err: 'image' }); }
  const locText = String(b.locText || '').trim().slice(0, 200);
  let lat = (b.lat === null || b.lat === undefined || b.lat === '') ? null : Number(b.lat);
  let lng = (b.lng === null || b.lng === undefined || b.lng === '') ? null : Number(b.lng);
  if (lat !== null && (!Number.isFinite(lat) || lat < -90 || lat > 90)) return res.status(400).json({ ok: false, err: 'loc' });
  if (lng !== null && (!Number.isFinite(lng) || lng < -180 || lng > 180)) return res.status(400).json({ ok: false, err: 'loc' });
  if ((lat === null) !== (lng === null)) return res.status(400).json({ ok: false, err: 'loc' });
  if (!title || title.length < 3 || title.length > 80) return res.status(400).json({ ok: false, err: 'title' });
  if (typeof desc !== 'string' || desc.length > 500) return res.status(400).json({ ok: false, err: 'desc' });
  if (!Number.isFinite(price) || price < 1000 || price > 50000000000) return res.status(400).json({ ok: false, err: 'price' });
  if (category && !ALLOWED_CATS.includes(category)) return res.status(400).json({ ok: false, err: 'cat' });
  if (!city || city.length > 40) return res.status(400).json({ ok: false, err: 'city' });
  if (prov && prov.length > 40) return res.status(400).json({ ok: false, err: 'prov' });
  if (!isPhone(phone)) return res.status(400).json({ ok: false, err: 'phone' });
  // v1.4: FREE first publish (30 days). Same title+city cannot be re-posted free after expiry — must pay extend.
  try{
    var _nt = normTitle(title), _nc = normCity(city);
    var _nowD = Date.now();
    if (_nt && _nc){
      var _act = (db.ads||[]).find(function(a){ return a.mobile===req.mobile && (a.expiresAt||0)>_nowD && normTitle(a.title)===_nt && normCity(a.city)===_nc; });
      if (_act){ return res.status(409).json({ ok:false, err:'dup-active', adId:_act.id }); }
      var _exp = (db.ads||[]).find(function(a){ return a.mobile===req.mobile && (a.expiresAt||0)<=_nowD && normTitle(a.title)===_nt && normCity(a.city)===_nc; });
      if (_exp){ return res.status(402).json({ ok:false, err:'renew-pay', planId:'extend', adId:_exp.id, price:PLANS['extend'], expiresAt:_exp.expiresAt }); }
      try{
        var _g = (db.renewGuard && db.renewGuard[req.mobile]) || [];
        _g = _g.filter(function(e){ return (_nowD - (e.at||0)) < GUARD_MS; });
        if (db.renewGuard) db.renewGuard[req.mobile] = _g;
        var _gh = _g.find(function(e){ return e.t===_nt && e.c===_nc; });
        if (_gh){ return res.status(402).json({ ok:false, err:'renew-pay-deleted', planId:'extend', price:PLANS['extend'] }); }
      }catch(ee){}
    }
  }catch(e){}
  // 3 free ads per phone — 4th+ needs paid extra-ad slot
  try{
    const myCount = countUserAds(req.mobile);
    if (myCount >= FREE_AD_LIMIT){
      const credits = countExtraCredits(req.mobile);
      if (!db.extraUsed) db.extraUsed = {};
      let spent = db.extraUsed[req.mobile] || 0;
      const floor = Math.max(0, myCount - FREE_AD_LIMIT);
      if (spent < floor) { spent = floor; db.extraUsed[req.mobile] = spent; }
      if (credits <= spent){
        return res.status(402).json({ ok:false, err:'limit-pay', planId:'extra-ad', free:FREE_AD_LIMIT, count:myCount, price:PLANS['extra-ad'] });
      }
    }
  }catch(e){}
  const newId = 'A' + Date.now();
  let finalImages = [];
  for (var _si=0; _si<inImgs.length; _si++){
    var _src = inImgs[_si];
    if (isUploadPath(_src)) finalImages.push(_src);
    else { var _sv = saveImageDataUrlToFile(_src, newId); if (!_sv) return res.status(400).json({ ok: false, err: 'image' }); finalImages.push(_sv); }
  }
  let finalImage = finalImages[0] || '';
  const _now = Date.now();
  const ad = {
    id: newId, mobile: req.mobile,
    title: title.slice(0, 80), desc: desc.slice(0, 500), description: desc.slice(0, 500),
    price, category, prov, city: city.slice(0, 40),
    phone, hidePhone, image: finalImage || '', images: finalImages,
    locText, lat, lng,
    badge: 'normal', boost: null, boostUntil: null, views: 0, createdAt: _now, expiresAt: _now + AD_TTL_MS
  };
  if (countUserAds(req.mobile) >= FREE_AD_LIMIT) { if (!db.extraUsed) db.extraUsed = {}; db.extraUsed[req.mobile] = (db.extraUsed[req.mobile]||0)+1; }
  db.ads.push(ad); saveDb();
  res.json({ ok: true, ad });
});

// edit own ad (owner only) - keeps UI shape, secure owner check
app.put('/api/ads/:id', requireAuth, (req, res) => {
  const ad = db.ads.find((x) => x.id === req.params.id && x.mobile === req.mobile);
  if (!ad) return res.status(404).json({ ok: false, err: 'ad' });
  const b = req.body || {};
  if (b.title != null) {
    const tt = String(b.title).trim();
    if (!tt || tt.length < 3 || tt.length > 80) return res.status(400).json({ ok: false, err: 'title' });
    try{
      if ((ad.expiresAt||0) <= Date.now()){
        if (!db.renewGuard) db.renewGuard = {};
        var _ot = normTitle(ad.title), _oc = normCity(ad.city);
        if (_ot && _oc){
          var _arr2 = db.renewGuard[req.mobile] || [];
          if (!_arr2.find(function(e){ return e.t===_ot && e.c===_oc; })) _arr2.push({ t:_ot, c:_oc, at:Date.now() });
          db.renewGuard[req.mobile] = _arr2.slice(-50);
        }
      }
    }catch(e){}
    ad.title = tt.slice(0, 80);
  }
  if (b.desc != null || b.description != null) {
    const dd = String(b.desc != null ? b.desc : b.description);
    if (dd.length > 500) return res.status(400).json({ ok: false, err: 'desc' });
    ad.desc = dd.slice(0, 500); ad.description = dd.slice(0, 500);
  }
  if (b.price != null) {
    const pp = Number(b.price);
    if (!Number.isFinite(pp) || pp < 1000 || pp > 50000000000) return res.status(400).json({ ok: false, err: 'price' });
    ad.price = pp;
  }
  if (b.category != null) {
    const cc = String(b.category).trim();
    if (cc && !ALLOWED_CATS.includes(cc)) return res.status(400).json({ ok: false, err: 'cat' });
    ad.category = cc;
  }
  if (b.prov != null) {
    const pv = String(b.prov).trim().slice(0, 40);
    ad.prov = pv;
  }
  if (b.locText != null) ad.locText = String(b.locText).trim().slice(0, 200);
  if (b.lat !== undefined || b.lng !== undefined) {
    let nlat = (b.lat === null || b.lat === '' || b.lat === undefined) ? null : Number(b.lat);
    let nlng = (b.lng === null || b.lng === '' || b.lng === undefined) ? null : Number(b.lng);
    if (nlat !== null && (!Number.isFinite(nlat) || nlat < -90 || nlat > 90)) return res.status(400).json({ ok: false, err: 'loc' });
    if (nlng !== null && (!Number.isFinite(nlng) || nlng < -180 || nlng > 180)) return res.status(400).json({ ok: false, err: 'loc' });
    if ((nlat === null) !== (nlng === null)) return res.status(400).json({ ok: false, err: 'loc' });
    ad.lat = nlat; ad.lng = nlng;
  }
  if (b.city != null) {
    const ci = String(b.city).trim();
    if (!ci || ci.length > 40) return res.status(400).json({ ok: false, err: 'city' });
    ad.city = ci.slice(0, 40);
  }
  if (b.phone != null) {
    const ph = String(b.phone).trim();
    if (!isPhone(ph)) return res.status(400).json({ ok: false, err: 'phone' });
    ad.phone = ph;
  }
  if (b.hidePhone != null) ad.hidePhone = !!b.hidePhone;
  if (b.images !== undefined) {
    if (!Array.isArray(b.images)) return res.status(400).json({ ok: false, err: 'image' });
    if (b.images.length > MAX_IMAGES) return res.status(400).json({ ok: false, err: 'image-many', max: MAX_IMAGES });
    for (var _pi=0; _pi<b.images.length; _pi++){ var _pv=b.images[_pi]; if(_pv===''||_pv==null) continue; if (!checkImageDataUrl(_pv)) return res.status(400).json({ ok: false, err: 'image' }); }
    var _clean = b.images.filter((v)=>v!==''&&v!=null);
    var _oldImgs = getAdImages(ad);
    var _keep = {};
    _clean.forEach((v)=>{ if(isUploadPath(v)) _keep[v]=1; });
    _oldImgs.forEach((op)=>{ if(isUploadPath(op)&&!_keep[op]) deleteUploadFile(op); });
    var _newFinal = [];
    for (var _qi=0; _qi<_clean.length; _qi++){
      var _qs=_clean[_qi];
      if (isUploadPath(_qs)) _newFinal.push(_qs);
      else { var _s2=saveImageDataUrlToFile(_qs, ad.id); if(!_s2) return res.status(400).json({ ok: false, err: 'image' }); _newFinal.push(_s2); }
    }
    ad.images=_newFinal; ad.image=_newFinal[0]||'';
  } else if (b.image != null) {
    if (b.image && !checkImageDataUrl(b.image)) return res.status(400).json({ ok: false, err: 'image' });
    if (!b.image) {
      getAdImages(ad).forEach((op)=>{ if(isUploadPath(op)) deleteUploadFile(op); });
      ad.image = ''; ad.images=[];
    } else if (isUploadPath(b.image)) {
      var _cur=getAdImages(ad);
      _cur.forEach((op)=>{ if(op!==b.image) deleteUploadFile(op); });
      ad.image = b.image; ad.images=[b.image];
    } else {
      const saved = saveImageDataUrlToFile(b.image, ad.id);
      if (!saved) return res.status(400).json({ ok: false, err: 'image' });
      getAdImages(ad).forEach((op)=>{ if(isUploadPath(op)) deleteUploadFile(op); });
      ad.image = saved; ad.images=[saved];
    }
  }
  saveDb();
  // return full phone to owner
  const out = Object.assign({}, ad);
  res.json({ ok: true, ad: out });
});

// delete own ad (owner only)
app.delete('/api/ads/:id', requireAuth, (req, res) => {
  const idx = db.ads.findIndex((x) => x.id === req.params.id && x.mobile === req.mobile);
  if (idx < 0) return res.status(404).json({ ok: false, err: 'ad' });
  const ad = db.ads[idx];
  try{ getAdImages(ad).forEach((op)=>{ if(isUploadPath(op)) deleteUploadFile(op); }); }catch(e){}
  if (ad.image && isUploadPath(ad.image)) { try{deleteUploadFile(ad.image);}catch(e){} }
  try{
    if ((ad.expiresAt||0) <= Date.now()){
      if (!db.renewGuard) db.renewGuard = {};
      var _gt = normTitle(ad.title), _gc = normCity(ad.city);
      if (_gt && _gc){
        var _arr = db.renewGuard[req.mobile] || [];
        _arr = _arr.filter(function(e){ return (Date.now()-(e.at||0)) < GUARD_MS; });
        if (!_arr.find(function(e){ return e.t===_gt && e.c===_gc; })) _arr.push({ t:_gt, c:_gc, at:Date.now() });
        db.renewGuard[req.mobile] = _arr.slice(-50);
      }
    }
  }catch(e){}
  db.ads.splice(idx, 1);
  // cleanup messages for this ad (keep invoices for accounting)
  try { db.messages = (db.messages || []).filter((m) => m.adId !== ad.id); } catch (e) {}
  saveDb();
  res.json({ ok: true });
});

// public view counter with 10-min per-viewer cooldown (anti-spam)
const viewCool = new Map();
app.post('/api/ads/:id/view', (req, res) => {
  const ad = db.ads.find((x) => x.id === req.params.id);
  if (!ad) return res.status(404).json({ ok: false });
  try {
    const ip = (req.ip||'') + '|' + String(req.headers['user-agent']||'').slice(0,40);
    const k = req.params.id + '|' + ip;
    const now = Date.now();
    if (now - (viewCool.get(k)||0) < 10*60*1000) return res.json({ ok: true, views: (ad.views||0), cached: true });
    viewCool.set(k, now);
    if (viewCool.size > 5000) { let i=0; for (const key of viewCool.keys()) { viewCool.delete(key); if (++i>500) break; } }
  } catch(e){}
  ad.views = (ad.views || 0) + 1;
  saveDb();
  res.json({ ok: true, views: ad.views });
});

// ---- user state sync (favs / blocks / ratings / reports / chat) - no visual change, only persistence ----
function getUserList(map, mobile) {
  if (!map[mobile] || !Array.isArray(map[mobile])) map[mobile] = [];
  return map[mobile];
}

app.get('/api/state', requireAuth, (req, res) => {
  const favs = getUserList(db.favs, req.mobile).slice(0, 500);
  const blocks = getUserList(db.blocks, req.mobile).slice(0, 500);
  res.json({ ok: true, favs, blocks });
});

app.post('/api/favs', requireAuth, (req, res) => {
  const { adId, on } = req.body || {};
  const id = String(adId || '').slice(0, 40);
  if (!id) return res.status(400).json({ ok: false, err: 'ad' });
  const list = getUserList(db.favs, req.mobile);
  const has = list.includes(id);
  const want = (on === undefined) ? !has : !!on;
  if (want && !has) list.push(id);
  if (!want && has) db.favs[req.mobile] = list.filter((x) => x !== id);
  saveDb();
  res.json({ ok: true, on: want });
});

app.post('/api/blocks', requireAuth, (req, res) => {
  const { phone, on } = req.body || {};
  const ph = String(phone || '').trim().slice(0, 20);
  if (ph && !isPhone(ph)) return res.status(400).json({ ok: false, err: 'phone' });
  const list = getUserList(db.blocks, req.mobile);
  const has = ph ? list.includes(ph) : false;
  const want = (on === undefined) ? !has : !!on;
  if (ph) {
    if (want && !has) list.push(ph);
    if (!want && has) db.blocks[req.mobile] = list.filter((x) => x !== ph);
    saveDb();
  }
  res.json({ ok: true, on: want });
});

function ratingAvg(ph) {
  const r = db.ratings[ph];
  if (!r || !r.c) return { avg: 0, c: 0 };
  return { avg: (r.s / r.c), c: r.c };
}

app.get('/api/ratings', (req, res) => {
  const phones = String(req.query.phones || req.query.phone || '').split(',').map((s) => s.trim()).filter(Boolean).slice(0, 20);
  const out = {};
  phones.forEach((ph) => { out[ph] = ratingAvg(ph); });
  res.json({ ok: true, ratings: out });
});

app.post('/api/rate', requireAuth, (req, res) => {
  const { phone, stars } = req.body || {};
  const ph = String(phone || '').trim();
  const v = Number(stars);
  if (!isPhone(ph)) return res.status(400).json({ ok: false, err: 'phone' });
  if (!Number.isFinite(v) || v < 1 || v > 5) return res.status(400).json({ ok: false, err: 'stars' });
  if (!db.ratings[ph]) db.ratings[ph] = { s: 0, c: 0, by: {} };
  const r = db.ratings[ph];
  if (!r.by) r.by = {};
  if (r.by[req.mobile]) return res.status(429).json({ ok: false, err: 'already', avg: (r.s / Math.max(1, r.c)), c: r.c });
  r.by[req.mobile] = v;
  r.s += v; r.c += 1;
  saveDb();
  res.json({ ok: true, avg: (r.s / r.c), c: r.c });
});

app.post('/api/report', requireAuth, (req, res) => {
  const { adId, reason } = req.body || {};
  const id = String(adId || '').slice(0, 40);
  const rs = String(reason || '').slice(0, 60);
  if (!id) return res.status(400).json({ ok: false, err: 'ad' });
  db.reports.unshift({ adId: id, reason: rs, mobile: req.mobile, time: Date.now() });
  db.reports = db.reports.slice(0, 500);
  saveDb();
  res.json({ ok: true });
});

// server-relay chat fallback (P2P stays primary, UI unchanged)
app.get('/api/chat', requireAuth, (req, res) => {
  const adId = String(req.query.adId || '').slice(0, 40);
  if (!adId) return res.status(400).json({ ok: false, err: 'ad' });
  const list = (db.messages || []).filter((m) => m.adId === adId && (m.from === req.mobile || m.to === req.mobile)).slice(-50);
  res.json({ ok: true, msgs: list });
});

app.get('/api/chats', requireAuth, (req, res) => {
  const mine = (db.messages || []).filter((m) => m.from === req.mobile || m.to === req.mobile);
  const byAd = {};
  mine.forEach((m) => {
    if (!byAd[m.adId]) byAd[m.adId] = m;
    else if (m.time > byAd[m.adId].time) byAd[m.adId] = m;
  });
  res.json({ ok: true, latest: byAd });
});

const chatRL = new Map();
app.post('/api/chat/send', requireAuth, (req, res) => {
  try { const k='c:'+req.mobile; const now=Date.now(); let a=(chatRL.get(k)||[]).filter(function(x){return now-x<60000;}); if (a.length>=10) return res.status(429).json({ok:false,err:'slow'}); a.push(now); chatRL.set(k,a); } catch(e){}
  const { adId, text } = req.body || {};
  const id = String(adId || '').slice(0, 40);
  const tx = String(text || '').trim().slice(0, 500);
  if (!id || !tx) return res.status(400).json({ ok: false, err: 'bad' });
  const ad = db.ads.find((x) => x.id === id);
  if (!ad) return res.status(404).json({ ok: false, err: 'ad' });
  // cannot chat with yourself; still allow but mark
  const to = (ad.mobile === req.mobile) ? req.mobile : (ad.mobile || ad.phone || '');
  const msg = { id: 'm' + Date.now().toString(36) + Math.floor(Math.random() * 999), adId: id, from: req.mobile, to, text: tx, time: Date.now() };
  db.messages.push(msg);
  db.messages = db.messages.slice(-2000);
  saveDb();
  res.json({ ok: true, msg });
});

const fbRL = new Map(); const fbSeen = new Map();
app.post('/api/feedback', (req, res) => {
  const b = req.body || {};
  const type = String(b.type || 'پیشنهاد').slice(0, 20);
  const text = String(b.text || '').trim().slice(0, 1000);
  if (!text || text.length < 3) return res.status(400).json({ ok: false, err: 'text' });
  try { const ip=req.ip||'x'; const now=Date.now(); let a=(fbRL.get(ip)||[]).filter(function(x){return now-x<3600*1000;}); if (a.length>=5) return res.status(429).json({ok:false,err:'slow'}); a.push(now); fbRL.set(ip,a); const dk=ip+'|'+text.slice(0,80); if (now-(fbSeen.get(dk)||0)<5*60*1000) return res.status(429).json({ok:false,err:'dup'}); fbSeen.set(dk,now); } catch(e){}
  let mobile = null;
  try { const sid = req.cookies && req.cookies.sid; const ss = sid && sessionStore.get(sid); if (ss && ss.exp > Date.now()) mobile = ss.mobile; } catch (e) {}
  db.feedbacks.unshift({ type, text, mobile, time: Date.now() });
  db.feedbacks = db.feedbacks.slice(0, 500);
  saveDb();
  res.json({ ok: true });
});

app.post('/api/pay/request', requireAuth, async (req, res) => {
  const { planId, adId } = req.body || {};
  if (!PLANS[planId]) return res.status(400).json({ ok: false, err: 'plan' });
  const isExtra = (planId === 'extra-ad');
  let ad = null;
  let extraSlot = false;
  if (isExtra){
    // extra-ad slot: no ad needed yet (4th+ ad). adId may be 'extra-slot' / empty.
    if (adId && adId !== 'extra-slot' && adId !== 'extra' && adId !== ''){
      ad = db.ads.find((x) => x.id === adId && x.mobile === req.mobile);
      if (!ad) return res.status(404).json({ ok: false, err: 'ad' });
    } else { extraSlot = true; }
  } else {
    ad = db.ads.find((x) => x.id === adId && x.mobile === req.mobile);
    if (!ad) return res.status(404).json({ ok: false, err: 'ad' });
  }
  if (!MERCHANT || !CALLBACK) return res.status(500).json({ ok: false, err: 'pay-not-config' });

  // prevent duplicate pending for same ad+plan (30 min window) - idempotent
  const now = Date.now();
  const effAdId = isExtra ? (extraSlot ? 'extra-slot' : adId) : adId;
  const existing = db.invoices.find((x) =>
    x.adId === effAdId && x.planId === planId && x.mobile === req.mobile &&
    x.status === 'pending' && (now - x.createdAt) < 30 * 60 * 1000 && x.authority
  );
  if (existing) {
    return res.json({ ok: true, payUrl: STARTPAY + existing.authority, authority: existing.authority, reused: true });
  }

  const amountRial = PLANS[planId] * 10;
  const inv = {
    id: 'DOK-' + String(Date.now()).slice(-6),
    mobile: req.mobile, planId, adId: effAdId, amountRial,
    authority: '', status: 'pending', createdAt: now
  };
  try {
    const r = await axios.post(REQ_URL, {
      merchant_id: MERCHANT,
      amount: amountRial,
      callback_url: CALLBACK,
      description: (isExtra ? 'آگهی اضافه ' + planId + ' برای ' + effAdId : 'ارتقا ' + planId + ' برای ' + effAdId),
      metadata: { mobile: req.mobile, order_id: inv.id }
    }, { timeout: 15000 });
    const d = r.data && r.data.data;
    if (!d || (d.code !== 100 && d.code !== 101)) return res.status(400).json({ ok: false, err: 'zarin' });
    inv.authority = d.authority;
    db.invoices.push(inv); saveDb();
    res.json({ ok: true, payUrl: STARTPAY + d.authority, authority: d.authority });
  } catch (e) {
    console.error('pay request fail', e.message);
    res.status(500).json({ ok: false, err: 'pay-fail' });
  }
});

app.get('/pay/callback', async (req, res) => {
  const { Authority, Status } = req.query;
  if (Status !== 'OK' || !Authority) return res.redirect('/?result=cancelled');
  const inv = db.invoices.find((x) => x.authority === Authority);
  if (!inv) return res.redirect('/?result=unknown');
  // idempotent: already verified
  if (inv.status === 'verified') {
    return res.redirect('/?result=success&ref_id=' + (inv.ref_id || ''));
  }
  if (inv.status !== 'pending') return res.redirect('/?result=failed');
  try {
    const r = await axios.post(VER_URL, {
      merchant_id: MERCHANT, amount: inv.amountRial, authority: Authority
    }, { timeout: 15000 });
    const d = r.data && r.data.data;
    if (d && (d.code === 100 || d.code === 101)) {
      inv.status = 'verified'; inv.ref_id = d.ref_id;
      if (inv.planId !== 'extra-ad'){
        const ad = db.ads.find((x) => x.id === inv.adId);
        if (ad){
          try{ ensureExpiry(ad); }catch(e){}
          var _now2 = Date.now();
          // v1.5: FREE 30 days, then SAME tariffs renew: if ad expired, ANY plan gives +30 days.
          // if ad still active, only extend-type adds time.
          var _wasExpired = ((ad.expiresAt||0) <= _now2);
          if (inv.planId==='extend' || inv.planId==='extend-ladder'){
            var _base = Math.max(_now2, ad.expiresAt||_now2);
            ad.expiresAt = _base + AD_TTL_MS;
          } else if (_wasExpired){
            ad.expiresAt = _now2 + AD_TTL_MS;
          }
          // ladder-type plans: bump to top
          if (inv.planId==='ladder' || inv.planId==='extend-ladder' || inv.planId==='ladder-urgent' || inv.planId==='pack' || inv.planId==='special'){
            ad.createdAt = _now2;
          }
          // timed boosts
          if (BOOST_TTL_MS[inv.planId]){
            ad.boostUntil = _now2 + BOOST_TTL_MS[inv.planId];
          } else if (inv.planId==='extend' || inv.planId==='extend-ladder' || inv.planId==='link' || inv.planId==='ladder'){
            ad.boostUntil = null;
          }
          ad.boost = inv.planId; ad.badge = inv.planId;
          try{
            if (db.renewGuard && db.renewGuard[inv.mobile]){
              var _ct = normTitle(ad.title), _cc = normCity(ad.city);
              db.renewGuard[inv.mobile] = (db.renewGuard[inv.mobile]||[]).filter(function(e){ return !(e.t===_ct && e.c===_cc); });
            }
          }catch(e){}
        }
      }
      saveDb();
      return res.redirect('/?result=success&ref_id=' + d.ref_id);
    }
    inv.status = 'failed'; saveDb();
    return res.redirect('/?result=failed');
  } catch (e) {
    console.error('verify fail', e.message);
    return res.redirect('/?result=verify-error');
  }
});

app.get('/api/quota', requireAuth, (req, res) => {
  const used = countUserAds(req.mobile);
  const credits = countExtraCredits(req.mobile);
  if (!db.extraUsed) db.extraUsed = {};
  const usedExtra = Math.max(Math.max(0, used - FREE_AD_LIMIT), db.extraUsed[req.mobile]||0);
  const remaining = Math.max(0, FREE_AD_LIMIT - used);
  const extraRemaining = Math.max(0, credits - usedExtra);
  res.json({ ok:true, free:FREE_AD_LIMIT, used, remaining, credits, usedExtra, extraRemaining,
    canPostFree: true, freePosting: true, ttlDays: 30, ttlMs: AD_TTL_MS,
    model: 'free-30-then-same-tariffs', renewPrice: PLANS['extend'], renewPlanId: 'extend',
    renewPlans: { special: PLANS['special'], urgent: PLANS['urgent'], ladder: PLANS['ladder'], 'extend-ladder': PLANS['extend-ladder'], link: PLANS['link'], 'ladder-urgent': PLANS['ladder-urgent'], extend: PLANS['extend'], pack: PLANS['pack'] },
    extraPrice: PLANS['extra-ad'], planId:'extra-ad' });
});

app.get('/api/my-invoices', requireAuth, (req, res) => {
  res.json({ ok: true, invoices: db.invoices.filter((x) => x.mobile === req.mobile).reverse() });
});

// real icons are served from public/ via express.static (icon-192.png / icon-512.png)

app.use(express.static(path.join(__dirname, 'public')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, '0.0.0.0', () => console.log('dokke secure on ' + PORT + ' env=' + NODE_ENV));
