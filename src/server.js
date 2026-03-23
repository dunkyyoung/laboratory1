require('dotenv').config();

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const path = require('path');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');

const { readJson, writeJson } = require('./utils/fileDb');
const { sanitizeUser } = require('./utils/sanitize');
const { logAttempt } = require('./utils/logger');
const { authenticate } = require('./middlewares/authenticate');
const { authorize } = require('./middlewares/authorize');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'fallback_secret';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '15m';
const REFRESH_EXPIRES_IN = process.env.REFRESH_EXPIRES_IN || '7d';
const BCRYPT_ROUNDS = Number(process.env.BCRYPT_ROUNDS || 10);

const USERS_FILE = path.join(__dirname, 'data/users.json');
const RESET_TOKENS_FILE = path.join(__dirname, 'data/resetTokens.json');

app.use(express.json());

const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 3,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again in 1 minute.' }
});

function validatePassword(password) {
  return typeof password === 'string' && password.length >= 8;
}

function validateRole(role) {
  return ['user', 'moderator', 'admin'].includes(role);
}

async function seedAdmin() {
  const users = await readJson(USERS_FILE, []);
  if (!users.length) {
    const passwordHash = await bcrypt.hash('Admin123!', BCRYPT_ROUNDS);
    users.push({
      id: 1,
      username: 'admin',
      passwordHash,
      role: 'admin',
      lastLogin: null,
      activeSessionId: null,
      refreshTokenHash: null,
      createdAt: new Date().toISOString()
    });
    await writeJson(USERS_FILE, users);
  }
}

function signAccessToken(user) {
  return jwt.sign(
    {
      userId: user.id,
      username: user.username,
      role: user.role,
      sessionId: user.activeSessionId
    },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
}

function signRefreshToken(user) {
  return jwt.sign(
    {
      userId: user.id,
      sessionId: user.activeSessionId,
      type: 'refresh'
    },
    JWT_SECRET,
    { expiresIn: REFRESH_EXPIRES_IN }
  );
}

app.get('/', (_req, res) => {
  res.json({ service: 'Secure Auth Microservice', status: 'ok' });
});

app.post('/register', async (req, res) => {
  try {
    const { username, password, role = 'user' } = req.body;

    if (!username || !validatePassword(password)) {
      return res.status(400).json({
        error: 'Username is required and password must be at least 8 characters'
      });
    }

    if (!validateRole(role)) {
      return res.status(400).json({ error: 'Invalid role' });
    }

    const users = await readJson(USERS_FILE, []);
    const exists = users.some((u) => u.username.toLowerCase() === String(username).toLowerCase());

    if (exists) {
      return res.status(409).json({ error: 'Username already exists' });
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

    const newUser = {
      id: users.length ? Math.max(...users.map((u) => u.id)) + 1 : 1,
      username: String(username).trim(),
      passwordHash,
      role,
      lastLogin: null,
      activeSessionId: null,
      refreshTokenHash: null,
      createdAt: new Date().toISOString()
    };

    users.push(newUser);
    await writeJson(USERS_FILE, users);

    res.status(201).json({
      message: 'User registered successfully',
      user: sanitizeUser(newUser)
    });
  } catch (_error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/login', loginLimiter, async (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  try {
    const { username, password } = req.body;
    const users = await readJson(USERS_FILE, []);
    const user = users.find((u) => u.username === username);

    if (!user) {
      await logAttempt({ username, success: false, reason: 'user_not_found', ip });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const isMatch = await bcrypt.compare(password || '', user.passwordHash);
    if (!isMatch) {
      await logAttempt({ username, success: false, reason: 'wrong_password', ip });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    user.activeSessionId = uuidv4();
    user.lastLogin = new Date().toISOString();

    const accessToken = signAccessToken(user);
    const refreshToken = signRefreshToken(user);
    user.refreshTokenHash = await bcrypt.hash(refreshToken, BCRYPT_ROUNDS);

    await writeJson(USERS_FILE, users);
    await logAttempt({ username, success: true, reason: 'login_success', ip });

    res.json({
      message: 'Login successful',
      accessToken,
      refreshToken,
      user: sanitizeUser(user)
    });
  } catch (_error) {
    await logAttempt({ username: req.body?.username, success: false, reason: 'server_error', ip });
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token is required' });
    }

    const payload = jwt.verify(refreshToken, JWT_SECRET);
    if (payload.type !== 'refresh') {
      return res.status(401).json({ error: 'Invalid refresh token type' });
    }

    const users = await readJson(USERS_FILE, []);
    const user = users.find((u) => u.id === payload.userId);
    if (!user || user.activeSessionId !== payload.sessionId || !user.refreshTokenHash) {
      return res.status(401).json({ error: 'Refresh token is invalid' });
    }

    const isValidStoredToken = await bcrypt.compare(refreshToken, user.refreshTokenHash);
    if (!isValidStoredToken) {
      return res.status(401).json({ error: 'Refresh token is invalid' });
    }

    const newAccessToken = signAccessToken(user);
    res.json({ accessToken: newAccessToken });
  } catch (_error) {
    res.status(401).json({ error: 'Invalid or expired refresh token' });
  }
});

app.post('/logout', authenticate, async (req, res) => {
  const users = await readJson(USERS_FILE, []);
  const user = users.find((u) => u.id === req.user.userId);

  if (user) {
    user.activeSessionId = null;
    user.refreshTokenHash = null;
    await writeJson(USERS_FILE, users);
  }

  res.json({ message: 'Logout successful' });
});

app.get('/profile', authenticate, async (req, res) => {
  const users = await readJson(USERS_FILE, []);
  const user = users.find((u) => u.id === req.user.userId);

  res.json({
    message: 'Protected profile data',
    user: sanitizeUser(user)
  });
});

app.get('/moderator', authenticate, authorize('moderator', 'admin'), (req, res) => {
  res.json({ message: 'Moderator panel', role: req.user.role });
});

app.get('/admin', authenticate, authorize('admin'), (req, res) => {
  res.json({ message: 'Admin panel', role: req.user.role });
});

app.post('/password-reset/request', async (req, res) => {
  try {
    const { username } = req.body;
    const users = await readJson(USERS_FILE, []);
    const user = users.find((u) => u.username === username);

    if (!user) {
      return res.json({ message: 'If user exists, reset token has been generated' });
    }

    const resetTokens = await readJson(RESET_TOKENS_FILE, []);
    const rawToken = crypto.randomBytes(24).toString('hex');
    const tokenHash = await bcrypt.hash(rawToken, BCRYPT_ROUNDS);

    resetTokens.push({
      id: uuidv4(),
      userId: user.id,
      tokenHash,
      expiresAt: Date.now() + 10 * 60 * 1000,
      used: false
    });

    await writeJson(RESET_TOKENS_FILE, resetTokens);

    res.json({
      message: 'Password reset token generated',
      resetToken: rawToken,
      expiresInMinutes: 10
    });
  } catch (_error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.post('/password-reset/confirm', async (req, res) => {
  try {
    const { username, resetToken, newPassword } = req.body;

    if (!validatePassword(newPassword)) {
      return res.status(400).json({ error: 'New password must be at least 8 characters' });
    }

    const users = await readJson(USERS_FILE, []);
    const user = users.find((u) => u.username === username);
    if (!user) {
      return res.status(400).json({ error: 'Invalid token or user' });
    }

    const resetTokens = await readJson(RESET_TOKENS_FILE, []);
    const candidate = resetTokens.find((t) => t.userId === user.id && !t.used && t.expiresAt > Date.now());

    if (!candidate) {
      return res.status(400).json({ error: 'No active reset token found' });
    }

    const isValid = await bcrypt.compare(resetToken || '', candidate.tokenHash);
    if (!isValid) {
      return res.status(400).json({ error: 'Invalid reset token' });
    }

    user.passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
    user.activeSessionId = null;
    user.refreshTokenHash = null;
    candidate.used = true;

    await writeJson(USERS_FILE, users);
    await writeJson(RESET_TOKENS_FILE, resetTokens);

    res.json({ message: 'Password updated successfully' });
  } catch (_error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.get('/users', authenticate, authorize('admin'), async (_req, res) => {
  const users = await readJson(USERS_FILE, []);
  res.json({ users: users.map(sanitizeUser) });
});

seedAdmin().then(() => {
  app.listen(PORT, () => {
    console.log(`Secure auth microservice started on http://localhost:${PORT}`);
  });
});
