const jwt = require('jsonwebtoken');
const path = require('path');
const { readJson } = require('../utils/fileDb');
const USERS_FILE = path.join(__dirname, '../data/users.json');

async function authenticate(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;

    if (!token) {
      return res.status(401).json({ error: 'Access token is required' });
    }

    const payload = jwt.verify(token, process.env.JWT_SECRET);
    const users = await readJson(USERS_FILE, []);
    const user = users.find((u) => u.id === payload.userId);

    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }

    if (user.activeSessionId !== payload.sessionId) {
      return res.status(401).json({ error: 'Session expired or replaced by another login' });
    }

    req.user = payload;
    next();
  } catch (_error) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

module.exports = { authenticate };
