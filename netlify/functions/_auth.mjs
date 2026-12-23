import crypto from 'node:crypto';

export const APP_ID = process.env.FACEBOOK_APP_ID;
export const APP_SECRET = process.env.FACEBOOK_APP_SECRET;
export const ADMIN_ID = process.env.FACEBOOK_ADMIN_ID;
export const SESSION_SECRET = process.env.SESSION_SECRET;

export function cookieValue(event, name) {
  const raw = event.headers?.cookie || event.headers?.Cookie || '';
  const item = raw.split(';').map(v => v.trim()).find(v => v.startsWith(name + '='));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : '';
}

export function sign(value) {
  return crypto.createHmac('sha256', SESSION_SECRET || '').update(value).digest('base64url');
}

export function makeSession(user) {
  const payload = Buffer.from(JSON.stringify({ id: user.id, name: user.name, exp: Date.now() + 7 * 86400000 })).toString('base64url');
  return `${payload}.${sign(payload)}`;
}

export function readSession(event) {
  if (!SESSION_SECRET) return null;
  const token = cookieValue(event, 'sg_session');
  const [payload, signature] = token.split('.');
  if (!payload || !signature) return null;
  const actual = Buffer.from(signature);
  const expected = Buffer.from(sign(payload));
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    return data.exp > Date.now() ? data : null;
  } catch {
    return null;
  }
}

export function headers(extra = {}) {
  return { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra };
}

export function json(statusCode, data, extra = {}) {
  return { statusCode, headers: headers(extra), body: JSON.stringify(data) };
}

export function siteUrl(event) {
  const proto = event.headers?.['x-forwarded-proto'] || 'https';
  const host = event.headers?.host;
  return `${proto}://${host}`;
}

export function redirect(location, extra = {}) {
  return { statusCode: 302, headers: { location, 'cache-control': 'no-store', ...extra }, body: '' };
}