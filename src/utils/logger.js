const fs = require('fs').promises;
const path = require('path');
const LOG_FILE = path.join(__dirname, '../../logs/auth.log');

async function logAttempt({ username, success, reason, ip }) {
  const line = `[${new Date().toISOString()}] ip=${ip} user=${username || 'unknown'} success=${success} reason="${reason}"\n`;
  await fs.mkdir(path.dirname(LOG_FILE), { recursive: true });
  await fs.appendFile(LOG_FILE, line, 'utf-8');
}

module.exports = { logAttempt, LOG_FILE };
