const crypto = require('crypto');
const canary = require('./lib/canary');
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

// توقيع/تحقق تذكرة جلسة قصيرة العمر (24 ساعة) بدل إعادة إرسال الرمز السري مع كل طلب.
// المفتاح السري هو PIN_HASH نفسه — متغيّر بيئي موجود مسبقًا وغير مكشوف للعميل أبدًا.
function signExp(exp) {
  return crypto.createHmac('sha256', process.env.PIN_HASH).update(String(exp)).digest('hex');
}
function makeToken() {
  const exp = Date.now() + 24 * 60 * 60 * 1000;
  return Buffer.from(String(exp)).toString('base64url') + '.' + signExp(exp);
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

  let rl;
  try {
    // عنوان العميل: نفضّل الترويسة التي تضعها Netlify نفسها (لا يستطيع العميل تزويرها)،
    // وX-Forwarded-For مجرد احتياط لأن العميل يستطيع كتابة أول عنصر فيه بحرية.
    const ip = (event.headers['x-nf-client-connection-ip'] ||
      (event.headers['x-forwarded-for'] || '').split(',')[0] || 'x').trim() || 'x';
    const rlKey = 'rl:' + encodeURIComponent(ip);
    rl = await R('/incr/' + rlKey);
    if (rl.result === 1) await R('/expire/' + rlKey + '/300');
  } catch (e) { return resp(503, { error: 'unavailable' }); }
  if (rl.result > 15) return resp(429, { error: 'locked' });

  // تسجيل الدخول: يتطلب مفتاح التاجر (من المتغيّر MERCHANT_KEY) ثم الرمز السري، ثم يُصدر تذكرة جلسة
  if (b.check) {
    // 1) مفتاح التاجر: يُفحص قبل أي عملية مكلفة. إن لم يُضبط المتغيّر نتجاوز الفحص
    //    (توافق خلفي حتى لا يُقفل المتجر بالخطأ).
    const mk = process.env.MERCHANT_KEY;
    if (mk) {
      const h = (x) => crypto.createHash('sha256').update(String(x || '')).digest();
      if (!crypto.timingSafeEqual(h(b.k), h(mk))) return resp(401, { error: 'key' });
    }
    // 2) قفل عام بعد محاولات رمز سري خاطئة (بغض النظر عن العنوان): نعدّ المحاولة أولًا بعدّاد ذرّي
    //    ثم نتحقق، فلا تتجاوز المحاولات المتزامنة الحد. أي خلل في Redis يرفض الطلب (يفشل مغلقًا).
    let n;
    try {
      const f = await R('/incr/pinfail');
      if (!f || typeof f.result !== 'number') return resp(503, { error: 'unavailable' });
      n = f.result;
      if (n <= 10) {
        const e = await R('/expire/pinfail/900');
        if (!e || e.error) return resp(503, { error: 'unavailable' });
      }
    } catch (e) { return resp(503, { error: 'unavailable' }); }
    if (n > 10) return resp(429, { error: 'locked' });

    const hash = crypto.pbkdf2Sync(
      String(b.pin || '').slice(0, 64),
      Buffer.from(process.env.PIN_SALT, 'base64'),
      310000, 32, 'sha256'
    ).toString('hex');
    const a = Buffer.from(hash, 'hex');
    const c = Buffer.from(process.env.PIN_HASH, 'hex');
    if (a.length !== c.length || !crypto.timingSafeEqual(a, c))
      return resp(401, { error: 'pin' });
    try { await R('/del/pinfail'); } catch (e) { /* أفضل محاولة؛ ينتهي العدّاد بمدته */ }
    return resp(200, { ok: true, token: makeToken() });
  }

  // إنشاء رابط: يتطلب تذكرة جلسة صالحة بدل الرمز السري
  if (!verifyToken(b.token)) return resp(401, { error: 'auth' });

  // إلغاء رابط فورًا (يتطلب تذكرة الجلسة نفسها): يحذف بيانات الرابط فيرى الزبون "لم يعد متاحًا".
  // لا نعلن النجاح إلا بعد التأكد أن الحذف تم فعلًا (وإعادة الحذف إن عاد المفتاح بسبب فتح متزامن).
  if (b.revoke) {
    const rid = String(b.id || '');
    if (!/^[A-Za-z0-9_-]{6,24}$/.test(rid)) return resp(400, { error: 'badid' });
    try {
      let existed = false;
      for (let attempt = 0; attempt < 2; attempt++) {
        const rs = await Promise.all(['d:', 'own:', 'views:'].map(pf => R('/del/' + pf + rid)));
        if (rs.some(x => !x || x.error)) return resp(503, { error: 'unavailable' });
        if (attempt === 0) existed = rs[0].result === 1;
        const chk = await R('/get/d:' + rid);
        if (!chk || chk.error) return resp(503, { error: 'unavailable' });
        if (!chk.result) return resp(200, { ok: true, existed });
      }
      return resp(503, { error: 'unavailable' });
    } catch (e) { return resp(503, { error: 'unavailable' }); }
  }

  const minutes = [5, 10, 30, 60, 720].includes(b.minutes) ? b.minutes : 5;
  const id = crypto.randomBytes(9).toString('base64url');

  // نوعان من المحتوى المعروض للزبون: مبلغ رقمي (الافتراضي، كما كان دائمًا)، أو
  // رسالة نصية حرة بدلًا منه (خيار جديد). كل من الاثنين مستقل تمامًا عن الآخر.
  const kind = b.kind === 'message' ? 'message' : 'amount';
  let data;
  if (kind === 'message') {
    const message = String(b.message || '').trim().slice(0, 300);
    if (!message) return resp(400, { error: 'message' });
    data = { kind: 'message', msg: message, minutes: minutes, createdAt: Date.now() };
  } else {
    const amount = Number(b.amount);
    if (!isFinite(amount) || amount <= 0 || amount > 1000000)
      return resp(400, { error: 'amount' });
    const note = String(b.note || '').slice(0, 120);
    // لا يبدأ عدّاد مدة العرض الآن — يبدأ عند أول فتح ناجح من الزبون (انظر view.js).
    // سقف أقصى قدره 24 ساعة لانتظار أول فتح، عبر TTL على المفتاح نفسه.
    data = {
      kind: 'amount',
      a: Math.round(amount * 100) / 100,
      m: note,
      minutes: minutes,
      createdAt: Date.now()
    };
  }
  // حد اختياري لعدد مرات العرض خلال المدة؛ قيمة غير مدعومة تُهمَل (= بلا حد، كما كان دائمًا)
  const maxViews = [1, 2, 3, 5, 10].includes(b.maxViews) ? b.maxViews : 0;
  if (maxViews) data.maxViews = maxViews;
  const MAX_WAIT_SEC = 24 * 60 * 60;
  try {
    await R('/set/d:' + id + '/' + encodeURIComponent(JSON.stringify(data)) + '?EX=' + MAX_WAIT_SEC);
  } catch (e) { return resp(503, { error: 'unavailable' }); }

  // رمز التتبع: يخص الرسائل النصية فقط (يُدمَج لاحقًا في نص الرسالة المعروض للزبون)
  const extra = maxViews ? { maxViews } : {};
  if (kind === 'message') return resp(200, Object.assign({ id, minutes, tag: canary.tagFor(id) }, extra));
  return resp(200, Object.assign({ id, minutes }, extra));
};
