// دالة التحقق: هل فتح الزبون الرابط؟ (قراءة فقط، محمية بتذكرة جلسة المحل)
const crypto = require('crypto');
const R = async (cmd) => {
  const res = await fetch(process.env.UPSTASH_REDIS_REST_URL + cmd, {
    headers: { Authorization: 'Bearer ' + process.env.UPSTASH_REDIS_REST_TOKEN }
  });
  return res.json();
};
const resp = (statusCode, obj) => ({
  statusCode,
  headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  body: JSON.stringify(obj)
});

// نفس منطق تذكرة الجلسة الموجود في create.js (بدون الرمز السري نفسه هنا إطلاقًا،
// لذا لا توجد هنا نقطة لتخمين الرمز السري — ولا حاجة لتحديد عدد المحاولات).
function signExp(exp) {
  return crypto.createHmac('sha256', process.env.PIN_HASH).update(String(exp)).digest('hex');
}
function verifyToken(token) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  let exp;
  try { exp = parseInt(Buffer.from(parts[0], 'base64url').toString('utf8'), 10); }
  catch (e) { return false; }
  if (!isFinite(exp) || exp < Date.now()) return false;
  let a, b;
  try {
    a = Buffer.from(signExp(exp), 'hex');
    b = Buffer.from(parts[1], 'hex');
  } catch (e) { return false; }
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return resp(405, { error: 'method' });
  let b;
  try { b = JSON.parse(event.body || '{}'); }
  catch { return resp(400, { error: 'bad' }); }

  if (!verifyToken(b.token)) return resp(401, { error: 'auth' });

  const id = String(b.id || '');
  if (!/^[A-Za-z0-9_-]{6,24}$/.test(id)) return resp(400, { error: 'badid' });

  let exists, opened;
  try {
    const d = await R('/get/d:' + id);
    exists = !!(d && d.result);
    const owner = await R('/get/own:' + id);
    opened = !!(owner && owner.result);
  } catch (e) { return resp(503, { error: 'unavailable' }); }

  return resp(200, { exists, opened });
};
