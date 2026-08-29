import express from 'express';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import dotenv from 'dotenv';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, 'data');
const PROFILES_PATH = path.join(DATA_DIR, 'profiles.json');
const INVITES_PATH = path.join(DATA_DIR, 'invites.json');
const ADMIN_PATH = path.join(__dirname, 'public', 'admin.html');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(PROFILES_PATH)) fs.writeFileSync(PROFILES_PATH, '[]', 'utf8');
if (!fs.existsSync(INVITES_PATH)) fs.writeFileSync(INVITES_PATH, '[]', 'utf8');

const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';

function getAdminCredentials() {
  return {
    username: String(process.env.ADMIN_USERNAME || 'admin').trim(),
    password: String(process.env.ADMIN_PASSWORD || 'test123').trim(),
  };
}

function persistAdminCredentials(username, password) {
  const envPath = path.join(__dirname, '.env');
  let content = '';

  if (fs.existsSync(envPath)) {
    content = fs.readFileSync(envPath, 'utf8');
  }

  const lines = content
    .split(/\r?\n/)
    .filter((line) => !/^ADMIN_USERNAME=|^ADMIN_PASSWORD=|^JWT_SECRET=|^PORT=/.test(line.trim()));

  lines.push(`ADMIN_USERNAME=${String(username).trim()}`);
  lines.push(`ADMIN_PASSWORD=${String(password).trim()}`);
  fs.writeFileSync(envPath, `${lines.join('\n')}\n`, 'utf8');
  process.env.ADMIN_USERNAME = String(username).trim();
  process.env.ADMIN_PASSWORD = String(password).trim();
}

function readProfiles() {
  try {
    const raw = fs.readFileSync(PROFILES_PATH, 'utf8');
    const data = JSON.parse(raw);
    return Array.isArray(data) ? data : [];
  } catch (error) {
    return [];
  }
}

function writeProfiles(data) {
  fs.writeFileSync(PROFILES_PATH, JSON.stringify(data, null, 2), 'utf8');
}

function readInvites() {
  try {
    const raw = fs.readFileSync(INVITES_PATH, 'utf8');
    const data = JSON.parse(raw);
    return Array.isArray(data) ? data : [];
  } catch (error) {
    return [];
  }
}

function writeInvites(data) {
  fs.writeFileSync(INVITES_PATH, JSON.stringify(data, null, 2), 'utf8');
}

function makeProfileId() {
  return `profile-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function sanitizeProfile(payload = {}) {
  return {
    id: payload.id || makeProfileId(),
    name: payload.name || 'Profil',
    profileName: payload.profileName || 'Profil',
    status: payload.status || 'active',
    createdAt: payload.createdAt || new Date().toISOString(),
    updatedAt: payload.updatedAt || new Date().toISOString(),
    accountKey: payload.accountKey || crypto.randomBytes(12).toString('hex'),
    ip: payload.ip || 'unknown',
    country: payload.country || 'unknown',
    city: payload.city || 'unknown',
    userAgent: payload.userAgent || 'unknown',
    data: payload.data || {},
  };
}

function requireAdmin(req, res, next) {
  const token = req.cookies.session || req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ ok: false, error: 'Brak sesji admina.' });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.role !== 'admin') return res.status(403).json({ ok: false, error: 'Brak uprawnień.' });
    req.admin = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ ok: false, error: 'Nieprawidłowy token.' });
  }
}

app.use(express.json({ limit: '5mb' }));
app.use(cookieParser());
app.use(express.static(__dirname));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/health', (req, res) => {
  res.json({ ok: true, status: 'running' });
});

app.post('/api/admin/login', async (req, res) => {
  const { username, password } = req.body || {};

  if (!username || !password) {
    return res.status(400).json({ ok: false, error: 'Login i hasło są wymagane.' });
  }

  const credentials = getAdminCredentials();
  const validUsername = String(username).trim() === credentials.username;
  const validPassword = String(password) === credentials.password;

  if (!validUsername || !validPassword) {
    return res.status(401).json({ ok: false, error: 'Nieprawidłowy login lub hasło.' });
  }

  const token = jwt.sign({ role: 'admin', username: credentials.username }, JWT_SECRET, { expiresIn: '8h' });
  res.cookie('session', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: false,
    maxAge: 8 * 60 * 60 * 1000,
  });

  res.json({ ok: true, username: credentials.username });
});

app.post('/api/admin/logout', (req, res) => {
  res.clearCookie('session');
  res.json({ ok: true });
});

app.post('/api/admin/change-credentials', requireAdmin, async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ ok: false, error: 'Login i hasło są wymagane.' });
  if (String(username).trim().length < 3) return res.status(400).json({ ok: false, error: 'Login jest za krótki.' });
  if (String(password).trim().length < 4) return res.status(400).json({ ok: false, error: 'Hasło jest za krótkie.' });

  const nextUsername = String(username).trim();
  const nextPassword = String(password).trim();

  persistAdminCredentials(nextUsername, nextPassword);

  res.json({ ok: true, username: nextUsername });
});

app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({ ok: true, username: req.admin.username });
});

app.get('/api/admin/profiles', requireAdmin, (req, res) => {
  const profiles = readProfiles();
  res.json({ ok: true, profiles });
});

app.get('/api/admin/logs', requireAdmin, (req, res) => {
  const profiles = readProfiles();
  const logs = profiles.map((profile) => ({
    ...profile,
    log_created: profile.updatedAt || profile.createdAt,
    country: profile.country || 'unknown',
    city: profile.city || 'unknown',
    ip: profile.ip || 'unknown',
    name: profile.name || 'Profil',
    surname: profile.surname || '',
    email: profile.data?.email || '',
  }));
  res.json({ ok: true, logs });
});

function createProfileLinkRecord() {
  const profiles = readProfiles();
  const profile = sanitizeProfile({
    id: makeProfileId(),
    name: `Profil ${profiles.length + 1}`,
    profileName: `Profil ${profiles.length + 1}`,
    active: true,
    status: 'active',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });

  profiles.unshift(profile);
  writeProfiles(profiles);

  const invite = {
    id: profile.id,
    token: profile.accountKey,
    status: 'active',
    created_at: profile.createdAt,
    expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    used_at: null,
    created_by: 'admin',
    link: `http://localhost:${PORT}/profiledata.html?account=${profile.id}&key=${profile.accountKey}`,
  };

  const invites = readInvites();
  invites.unshift(invite);
  writeInvites(invites);

  return {
    profile,
    link: invite.link,
    invite,
  };
}

app.post('/api/admin/create-profile-link', requireAdmin, (req, res) => {
  const { profile, link } = createProfileLinkRecord();
  res.json({ ok: true, link, url: link, profile });
});

app.post('/api/admin/invite', requireAdmin, (req, res) => {
  const { profile, link, invite } = createProfileLinkRecord();
  res.json({ ok: true, url: link, link, expiresAt: invite.expires_at, profile, token: invite.token, invite });
});

app.get('/api/admin/invites', requireAdmin, (req, res) => {
  const invites = readInvites();
  res.json({ ok: true, invites });
});

app.post('/api/admin/profiles/:id/rename', requireAdmin, (req, res) => {
  const { name } = req.body || {};
  const profiles = readProfiles();
  const index = profiles.findIndex((p) => p.id === req.params.id);
  if (index === -1) return res.status(404).json({ ok: false, error: 'Profil nie istnieje.' });

  const newName = String(name || '').trim() || `Profil ${index + 1}`;
  profiles[index].profileName = newName;
  profiles[index].name = newName;
  profiles[index].updatedAt = new Date().toISOString();
  writeProfiles(profiles);

  res.json({ ok: true, profile: profiles[index] });
});

app.post('/api/admin/profiles/:id/toggle', requireAdmin, (req, res) => {
  const profiles = readProfiles();
  const index = profiles.findIndex((p) => p.id === req.params.id);
  if (index === -1) return res.status(404).json({ ok: false, error: 'Profil nie istnieje.' });

  profiles[index].status = profiles[index].status === 'active' ? 'disabled' : 'active';
  profiles[index].updatedAt = new Date().toISOString();
  writeProfiles(profiles);

  res.json({ ok: true, profile: profiles[index] });
});

app.post('/api/admin/profiles/:id/toggle-status', requireAdmin, (req, res) => {
  const profiles = readProfiles();
  const index = profiles.findIndex((p) => p.id === req.params.id);
  if (index === -1) return res.status(404).json({ ok: false, error: 'Profil nie istnieje.' });

  profiles[index].status = profiles[index].status === 'active' ? 'disabled' : 'active';
  profiles[index].updatedAt = new Date().toISOString();
  writeProfiles(profiles);

  res.json({ ok: true, profile: profiles[index] });
});

app.delete('/api/admin/profiles/:id', requireAdmin, (req, res) => {
  const profiles = readProfiles();
  const index = profiles.findIndex((p) => p.id === req.params.id);
  if (index === -1) return res.status(404).json({ ok: false, error: 'Profil nie istnieje.' });

  const [removed] = profiles.splice(index, 1);
  writeProfiles(profiles);

  res.json({ ok: true, deleted: removed });
});

app.get('/api/profile/validate', (req, res) => {
  const { account, key } = req.query || {};
  if (!account || !key) return res.status(400).json({ ok: false, error: 'Brak danych profilu.' });

  const profiles = readProfiles();
  const profile = profiles.find((p) => p.id === String(account) && p.accountKey === String(key));
  if (!profile) return res.status(404).json({ ok: false, error: 'Niepoprawny link.' });
  if (profile.status === 'disabled') return res.status(403).json({ ok: false, error: 'To konto zostało wyłączone.' });

  res.json({ ok: true, profile });
});

app.get('/api/profile/:id', (req, res) => {
  const { id } = req.params;
  const { key } = req.query || {};
  const profiles = readProfiles();
  const profile = profiles.find((p) => p.id === String(id) && p.accountKey === String(key));

  if (!profile) return res.status(404).json({ ok: false, error: 'Brak profilu.' });
  res.json({ ok: true, profile });
});

app.post('/api/profile/:id/save', (req, res) => {
  const { id } = req.params;
  const { key } = req.query || {};
  const profiles = readProfiles();
  const index = profiles.findIndex((p) => p.id === String(id) && p.accountKey === String(key));

  if (index === -1) return res.status(404).json({ ok: false, error: 'Brak profilu.' });

  const profile = profiles[index];
  const data = req.body || {};
  profile.data = data;
  profile.updatedAt = new Date().toISOString();
  profile.ip = req.ip || profile.ip;
  profile.userAgent = req.headers['user-agent'] || profile.userAgent;
  writeProfiles(profiles);

  res.json({ ok: true, profile });
});

app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin', 'index.html'));
});

app.get('/admin.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin', 'index.html'));
});

app.get('/profile', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'profile', 'index.html'));
});

app.get('/profile.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'profile', 'index.html'));
});

app.get('/profiledata.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'profiledata.html'));
});

app.listen(PORT, () => {
  console.log('Server running on http://localhost:' + PORT);
  console.log('Admin panel ready');
});
