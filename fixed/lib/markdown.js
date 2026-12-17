// Remediated counterpart of ../vulnerable

const escapeHtml = (text) =>
  String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

// Renders a small markdown subset (bold, italic, code, http(s)/mailto links, line breaks).
// Input is HTML-escaped first, so no raw HTML or javascript: URL can survive.
function renderMarkdown(source) {
  return escapeHtml(source)
    .replace(
      /\[([^\]]+)\]\((https?:\/\/[^\s)*`]+|mailto:[^\s)*`]+)\)/g,
      (match, text, url) => `<a href="${url}" rel="noopener noreferrer">${text}</a>`
    )
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*]+)\*/g, '<em>$1</em>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\r?\n/g, '<br>');
}

module.exports = { renderMarkdown };
