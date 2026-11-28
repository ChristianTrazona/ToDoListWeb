// Small view helpers (PHP htmlspecialchars / date() equivalents).

export function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

export function initialsFrom(name) {
  const parts = String(name ?? "").trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "";
  const first = parts[0].slice(0, 1);
  const last = parts.length > 1 ? parts[parts.length - 1].slice(0, 1) : parts[0].slice(1, 2);
  return (first + last).toUpperCase();
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export function formatDeadline(value) {
  if (!value) return "no deadline";
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(value));
  if (!match) return "no deadline";
  const month = MONTHS[Number(match[2]) - 1] ?? "";
  return `⏰ ${month} ${Number(match[3])}`;
}

export function errorBox(message) {
  return `<div role="alert" style="background-color: #fee2e2; color: #b91c1c; border: 1px solid #fecaca; padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 16px;">${esc(message)}</div>`;
}

export function successBox(message) {
  return `<div role="status" style="background-color: #dcfce7; color: #166534; border: 1px solid #bbf7d0; padding: 12px 16px; border-radius: 8px; font-size: 13px; margin-bottom: 20px;">${esc(message)}</div>`;
}

export function errorBanner(message) {
  return `<div role="alert" style="background-color: #fee2e2; color: #b91c1c; border: 1px solid #fecaca; padding: 12px 16px; border-radius: 8px; font-size: 13px; margin-bottom: 20px;">${esc(message)}</div>`;
}

export function completionRate(done, total) {
  return total > 0 ? Math.round((done / total) * 100) : 0;
}
