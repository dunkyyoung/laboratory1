function escapeHtml(value = '') {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeUser(user) {
  return {
    id: user.id,
    username: escapeHtml(user.username),
    role: user.role,
    lastLogin: user.lastLogin || null
  };
}

module.exports = { escapeHtml, sanitizeUser };
