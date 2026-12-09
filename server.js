require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');
const TelegramBot = require('node-telegram-bot-api');

const app = express();
app.use(cors());
app.use(express.json());

// Load ECDSA Keys
const PRIVATE_KEY = fs.readFileSync(path.join(__dirname, 'keys', 'private.pem'), 'utf8');
const PUBLIC_KEY = fs.readFileSync(path.join(__dirname, 'keys', 'public.pem'), 'utf8');

// Database JSON Sederhana
const DB_FILE = path.join(__dirname, 'database.json');
let db = { licenses: [] };
if (fs.existsSync(DB_FILE)) {
  db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}
const saveDB = () => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));

// ==========================================
// 1. FUNGSI KRIPTOGRAFI SHA256withECDSA
// ==========================================
function signPayloadECDSA(payloadObject) {
  const sortedKeys = Object.keys(payloadObject).sort();
  const canonicalData = JSON.stringify(payloadObject, sortedKeys);

  const sign = crypto.createSign('SHA256');
  sign.update(canonicalData);
  sign.end();

  const signature = sign.sign(PRIVATE_KEY, 'base64');
  return { canonicalData, signature };
}

// ==========================================
// 2. REST API ENDPOINT UNTUK APLIKASI ANDROID
// ==========================================
app.post('/api/v1/license', (req, res) => {
  const {
    action,       // "Activate" | "heartbeat"
    key,          // License Key dari user
    deviceId,     // Android ID / Hardware UUID
    idToken,      // Token sesi / Firebase / Auth token dari client
    ver,          // Versi aplikasi
    binFp,        // Binary Fingerprint (hash file .so / native lib)
    model,        // Model HP
    brand,        // Brand HP
    androidVer,   // Versi OS
    apkSig        // SHA-256 Signature Certificate APK
  } = req.body;

  if (!action || !key || !deviceId || !apkSig) {
    return res.status(400).json({ status: 'error', message: 'Parameter tidak lengkap' });
  }

  const license = db.licenses.find(item => item.key === key);
  if (!license) {
    return res.status(404).json({ status: 'error', message: 'License Key tidak ditemukan' });
  }

  if (license.status !== 'ACTIVE') {
    return res.status(403).json({ status: 'error', message: 'License diblokir atau kadaluarsa' });
  }

  const now = Date.now();
  if (now > license.expiresAt) {
    license.status = 'EXPIRED';
    saveDB();
    return res.status(403).json({ status: 'error', message: 'Masa aktif license telah habis' });
  }

  const EXPECTED_APK_SIG = process.env.EXPECTED_APK_SIG || apkSig;
  if (apkSig !== EXPECTED_APK_SIG) {
    return res.status(403).json({ status: 'error', message: 'Integritas APK tidak valid (Modded)' });
  }

  if (action === 'Activate') {
    if (license.deviceId && license.deviceId !== DeviceId) {
      return res.status(403).json({ status: 'error', message: 'Key sudah terikat pada perangkat lain' });
    }
    license.deviceId = deviceId;
    license.deviceInfo = { model, brand, androidVer, ver, binFp, apkSig };
    license.activatedAt = now;
  } else if (action === 'heartbeat') {
    if (license.deviceId !== DeviceId) {
      return res.status(403).json({ status: 'error', message: 'DeviceId tidak cocok dengan aktivasi' });
    }
  } else {
    return res.status(400).json({ status: 'error', message: 'Action tidak dikenali' });
  }

  license.lastHeartbeat = now;
  saveDB();

  const leaseDurationMs = 30 * 60 * 1000;
  const leaseUntil = now + leaseDurationMs;
  const sessionToken = crypto.randomBytes(24).toString('hex');

  const securityHash = crypto
    .createHash('sha256')
    .update(`${Key}:${DeviceId}:${BinFp}:${ApkSig}:${leaseUntil}`)
    .digest('hex');

  const responsePayload = {
    action: action,
    key: license.key,
    deviceId: deviceId,
    idToken: idToken || null,
    ver: ver,
    binFp: binFp,
    Model: model,
    brand: brand,
    androidVer: androidVer,
    apkSig: apkSig,
    license_server_token_v2: `v2.${Buffer.from(`${license.key}:${now}`).toString('base64')}`,
    lease: leaseUntil,
    token: sessionToken,
    sh: securityHash,
    have: true
  };

  const { signature } = signPayloadECDSA(responsePayload);

  return res.json({
    status: 'success',
    data: responsePayload,
    signature: signature
  });
});

// ==========================================
// 3. ENDPOINT ADMIN UNTUK NEXT.JS DASHBOARD
// ==========================================
app.get('/api/admin/licenses', (req, res) => {
  res.json({ licenses: db.licenses, publicKey: PUBLIC_KEY });
});

app.post('/api/admin/generate', (req, res) => {
  const { days = 30, note = 'Web Admin' } = req.body;
  const newKey = `PRO-${uuidv4().split('-')[0].toUpperCase()}-${uuidv4().split('-')[1].toUpperCase()}`;
  const licenseObj = {
    key: newKey,
    status: 'ACTIVE',
    deviceId: null,
    deviceInfo: null,
    createdAt: Date.now(),
    expiresAt: Date.now() + parseInt(days) * 24 * 60 * 60 * 1000,
    lastHeartbeat: null,
app.post('/api/v1/license', (req, res) => {
  const {
    action,       // "Activate" | "heartbeat"
    key,          // License Key dari user
    deviceId,     // Android ID / Hardware UUID
    idToken,      // Token sesi / Firebase / Auth token dari client
    ver,          // Versi aplikasi
    binFp,        // Binary Fingerprint (hash file .so / native lib)
    model,        // Model HP
    brand,        // Brand HP
    androidVer,   // Versi OS
    apkSig        // SHA-256 Signature Certificate APK
  } = req.body || {};

  if (!action || !key || !deviceId || !apkSig) {
    return res.status(400).json({ status: 'error', message: 'Parameter tidak lengkap' });
  }

  const license = db.licenses.find(item => item.key === key);
  if (!license) {
    return res.status(404).json({ status: 'error', message: 'License Key tidak ditemukan' });
  }

  if (license.status !== 'ACTIVE') {
    return res.status(403).json({ status: 'error', message: 'License diblokir atau kadaluarsa' });
  }

  const now = Date.now();
  if (now > license.expiresAt) {
    license.status = 'EXPIRED';
    saveDB();
    return res.status(403).json({ status: 'error', message: 'Masa aktif license telah habis' });
  }

  const EXPECTED_APK_SIG = process.env.EXPECTED_APK_SIG || apkSig;
  if (apkSig !== EXPECTED_APK_SIG) {
    return res.status(403).json({ status: 'error', message: 'Integritas APK tidak valid (Modded)' });
  }

  if (action === 'Activate') {
    if (license.deviceId && license.deviceId !== deviceId) {
      return res.status(403).json({ status: 'error', message: 'Key sudah terikat pada perangkat lain' });
    }
    license.deviceId = deviceId;
    license.deviceInfo = { model, brand, androidVer, ver, binFp, apkSig };
    license.activatedAt = now;
  } else if (action === 'heartbeat') {
    if (license.deviceId !== deviceId) {
      return res.status(403).json({ status: 'error', message: 'DeviceId tidak cocok dengan aktivasi' });
    }
  } else {
    return res.status(400).json({ status: 'error', message: 'Action tidak dikenali' });
  }

  license.lastHeartbeat = now;
  saveDB();

  const leaseDurationMs = 30 * 60 * 1000;
  const leaseUntil = now + leaseDurationMs;
  const sessionToken = crypto.randomBytes(24).toString('hex');

  const securityHash = crypto
    .createHash('sha256')
    .update(`${key}:${deviceId}:${binFp || ''}:${apkSig}:${leaseUntil}`)
    .digest('hex');

  const responsePayload = {
    action: action,
    key: license.key,
    deviceId: deviceId,
    idToken: idToken || null,
    ver: ver || null,
    binFp: binFp || null,
    model: model || null,
    brand: brand || null,
    androidVer: androidVer || null,
    apkSig: apkSig,
    license_server_token_v2: `v2.${Buffer.from(`${license.key}:${now}`).toString('base64')}`,
    lease: leaseUntil,
    token: sessionToken,
    sh: securityHash,
    have: true
  };

  const { signature } = signPayloadECDSA(responsePayload);

  return res.json({
    status: 'success',
    data: responsePayload,
    signature: signature
  });
});

// ==========================================
// 3. ENDPOINT ADMIN UNTUK NEXT.JS DASHBOARD
// ==========================================
app.get('/api/admin/licenses', (req, res) => {
  res.json({ licenses: db.licenses, publicKey: PUBLIC_KEY });
});

app.post('/api/admin/generate', (req, res) => {
  const { days = 30, note = 'Web Admin' } = req.body || {};
  const parsedDays = Math.max(1, parseInt(days, 10) || 30);
  const newKey = `PRO-${uuidv4().split('-')[0].toUpperCase()}-${uuidv4().split('-')[1].toUpperCase()}`;
  const licenseObj = {
    key: newKey,
    status: 'ACTIVE',
    deviceId: null,
    deviceInfo: null,
    createdAt: Date.now(),
    expiresAt: Date.now() + parsedDays * 24 * 60 * 60 * 1000,
    lastHeartbeat: null,
    note
  };
  db.licenses.push(licenseObj);
  saveDB();
  res.json({ status: 'success', license: licenseObj });
});

app.post('/api/admin/reset-device', (req, res) => {
  const { key } = req.body || {};
  const license = db.licenses.find(l => l.key === key);
  if (!license) return res.status(404).json({ status: 'error', message: 'Not found' });
  license.deviceId = null;
  saveDB();
  res.json({ status: 'success' });
});

app.post('/api/admin/ban', (req, res) => {
  const { key } = req.body || {};
  const license = db.licenses.find(l => l.key === key);
  if (!license) return res.status(404).json({ status: 'error', message: 'Not found' });
  license.status = license.status === 'BANNED' ? 'ACTIVE' : 'BANNED';
  saveDB();
  res.json({ status: 'success' });
});

// ==========================================
// 4. INTEGRASI BOT TELEGRAM
// ==========================================
if (process.env.TELEGRAM_BOT_TOKEN && !process.env.TELEGRAM_BOT_TOKEN.startsWith('ISI_')) {
  const bot = new TelegramBot(process.env.TELEGRAM_BOT_TOKEN, { polling: true });

  bot.onText(/\/start/, (msg) => {
    bot.sendMessage(
      msg.chat.id,
      `🔐 *License Provider Bot*\n\nPerintah tersedia:\n` +
      `/gen <hari> <catatan> - Buat License Key baru\n` +
      `/cek <key> - Cek status & info perangkat\n` +
      `/reset <key> - Reset DeviceId (pindah HP)\n` +
      `/ban <key> - Blokir License Key`,
      { parse_mode: 'Markdown' }
    );
  });

  bot.onText(/\/gen (\d+)(?: (.+))?/, (msg, match) => {
    if (String(msg.chat.id) !== process.env.ADMIN_CHAT_ID) return;
    const days = parseInt(match[1]);
    const note = match[2] || `TG:${msg.from.username}`;
    const newKey = `PRO-${uuidv4().split('-')[0].toUpperCase()}-${uuidv4().split('-')[1].toUpperCase()}`;

    const licenseObj = {
      key: newKey,
      status: 'ACTIVE',
      deviceId: null,
      deviceInfo: null,
      createdAt: Date.now(),
      expiresAt: Date.now() + days * 24 * 60 * 60 * 1000,
      lastHeartbeat: null,
      note
    };
    db.licenses.push(licenseObj);
    saveDB();

    bot.sendMessage(
      msg.chat.id,
      `✅ *License Berhasil Dibuat*\n\nKey: \`${newKey}\`\nDurasi: ${days} Hari\nCatatan: ${note}`,
      { parse_mode: 'Markdown' }
    );
  });

  bot.onText(/\/cek (.+)/, (msg, match) => {
    const key = match[1].trim();
    const lic = db.licenses.find(l => l.key === key);
    if (!lic) return bot.sendMessage(msg.chat.id, '❌ Key tidak ditemukan.');

    const expDate = new Date(lic.expiresAt).toLocaleDateString('id-ID');
    const dev = lic.deviceInfo ? `${lic.deviceInfo.Brand} ${lic.deviceInfo.Model} (Android ${lic.deviceInfo.AndroidVer})` : 'Belum diaktivasi';
    bot.sendMessage(
      msg.chat.id,
      `📋 *Detail License*\n\nKey: \`${lic.key}\`\nStatus: *${lic.status}*\nExpired: ${expDate}\nDeviceId: \`${lic.deviceId || '-'}\`\nPerangkat: ${dev}`,
      { parse_mode: 'Markdown' }
    );
  });

  bot.onText(/\/reset (.+)/, (msg, match) => {
    if (String(msg.chat.id) !== process.env.ADMIN_CHAT_ID) return;
    const key = match[1].trim();
    const lic = db.licenses.find(l => l.key === key);
    if (!lic) return bot.sendMessage(msg.chat.id, '❌ Key tidak ditemukan.');

    lic.deviceId = null;
    saveDB();
    bot.sendMessage(msg.chat.id, `🔄 DeviceId untuk \`${key}\` berhasil di-reset.`, { parse_mode: 'Markdown' });
  });

  bot.onText(/\/ban (.+)/, (msg, match) => {
    if (String(msg.chat.id) !== process.env.ADMIN_CHAT_ID) return;
    const key = match[1].trim();
    const lic = db.licenses.find(l => l.key === key);
    if (!lic) return bot.sendMessage(msg.chat.id, '❌ Key tidak ditemukan.');

    lic.status = 'BANNED';
    saveDB();
    bot.sendMessage(msg.chat.id, `🚫 Key \`${key}\` telah diblokir.`, { parse_mode: 'Markdown' });
  });
}

app.listen(process.env.PORT || 8080, () => {
  console.log(`License Server berjalan di https://8080-agrfwoqfojmwov2mry2wxn3ume.instabox.tech:${process.env.PORT || 8080}`);
});
