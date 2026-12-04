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

// إغلاق الكشف بعد القراءة ("قراءة واحدة"): يخص الرسائل النصية فقط. يتحقق من أن الطالب
// هو الجهاز المالك ثم يحذف بيانات الرابط فورًا، ولا يعلن النجاح إلا بعد تأكّد الحذف فعلًا.
async function handleDone(event) {
  let b;
  try { b = JSON.parse(event.body || '{}'); }
  catch { return resp(400, { error: 'bad' }); }
  const id = String(b.id || '');
  const token = String(b.t || '').trim();
  if (b.done !== true) return resp(400, { error: 'bad' });
  if (!/^[A-Za-z0-9_-]{6,24}$/.test(id)) return resp(410, { error: 'gone' });
  if (!/^[A-Za-z0-9_-]{10,64}$/.test(token)) return resp(400, { error: 'notoken' });
  try {
    const g = await R('/get/d:' + id);
    if (g && g.error) return resp(503, { error: 'unavailable' });
    if (!g.result) return resp(410, { error: 'gone' });
    let data;
    try { data = JSON.parse(g.result); }
    catch { return resp(410, { error: 'gone' }); }
    if (data.kind !== 'message') return resp(400, { error: 'notallowed' });
    const owner = await R('/get/own:' + id);
    if (owner && owner.error) return resp(503, { error: 'unavailable' });
    if (!owner.result || owner.result !== token) return resp(403, { error: 'device' });
    const d1 = await R('/del/d:' + id);
    if (!d1 || d1.error) return resp(503, { error: 'unavailable' });
    const d2 = await R('/del/own:' + id);
    if (!d2 || d2.error) return resp(503, { error: 'unavailable' });
    try { await R('/del/views:' + id); } catch (e) { /* عدّاد المرات ينتهي بمدته على أي حال */ }
  } catch (e) { return resp(503, { error: 'unavailable' }); }
  return resp(200, { ok: true });
}

exports.handler = async (event) => {
  if (event.httpMethod === 'POST') return handleDone(event);
  const qs = event.queryStringParameters || {};
  const id = qs.id || '';
  const token = (qs.t || '').trim();
  if (!/^[A-Za-z0-9_-]{6,24}$/.test(id)) return resp(410, { error: 'gone' });
  if (!/^[A-Za-z0-9_-]{10,64}$/.test(token)) return resp(400, { error: 'notoken' });

  let data;
  let viewsLeft = null;
  try {
    const g = await R('/get/d:' + id);
    if (!g.result) return resp(410, { error: 'gone' });
    try { data = JSON.parse(g.result); }
    catch { return resp(410, { error: 'gone' }); }

    // حجز الجهاز المالك بأمر ذرّي SETNX: أول من ينجح بالحجز هو "الجهاز الأول"،
    // سواء كان هذا أول فتح على الإطلاق أو إعادة فتح لاحقة من نفس الجهاز.
    const claim = await R('/setnx/own:' + id + '/' + encodeURIComponent(token));
    if (!(claim && claim.result === 1)) {
      const owner = await R('/get/own:' + id);
      if (!owner.result || owner.result !== token) {
        return resp(403, { error: 'device' });
      }
    }

    if (!data.startedAt) {
      // أول فتح ناجح فعليًا من الجهاز المالك: يبدأ عدّاد مدة العرض من الآن،
      // وليس من لحظة إنشاء الرابط.
      data.startedAt = Date.now();
      data.exp = data.startedAt + data.minutes * 60000;
      const remainSec = data.minutes * 60 + 10;
      await R('/set/d:' + id + '/' + encodeURIComponent(JSON.stringify(data)) + '?EX=' + remainSec);
      await R('/expire/own:' + id + '/' + remainSec);
    } else if (Date.now() >= data.exp) {
      await R('/del/d:' + id);
      await R('/del/own:' + id);
      return resp(410, { error: 'gone' });
    }

    // حد عدد مرات العرض (اختياري، يحدّده المحل عند الإنشاء). يُحتسب فقط بعد نجاح فحص
    // الجهاز المالك والمدة، فلا يستطيع جهاز آخر استهلاك مرات العرض. العدّ بـINCR ذرّي.
    // وإن تعذّر العدّ فعليًا (خطأ Redis) نرفض بدل أن نسمح بعرض بلا حد: يفشل مغلقًا.
    const maxViews = Number(data.maxViews) || 0;
    if (maxViews > 0) {
      const c = await R('/incr/views:' + id);
      if (!c || typeof c.result !== 'number') return resp(503, { error: 'unavailable' });
      if (c.result > maxViews) {
        await Promise.allSettled([R('/del/d:' + id), R('/del/own:' + id), R('/del/views:' + id)]);
        return resp(410, { error: 'gone' });
      }
      viewsLeft = maxViews - c.result;
      // مفتاح العدّاد يُنظَّف مع نهاية المدة (أفضل محاولة؛ يُعاد ضبطه مع كل عرض)
      const remainSec = Math.max(1, Math.ceil((data.exp - Date.now()) / 1000) + 10);
      try { await R('/expire/views:' + id + '/' + remainSec); } catch (e) { /* أفضل محاولة */ }
    }
  } catch (e) { return resp(503, { error: 'unavailable' }); }

  const viewsInfo = viewsLeft === null ? {} : { viewsLeft: viewsLeft, maxViews: Number(data.maxViews) };

  // البيانات القديمة (قبل إضافة خيار "رسالة نصية") لا تحمل حقل kind إطلاقًا —
  // تُعامَل كـ"مبلغ" افتراضيًا للتوافق الخلفي.
  if (data.kind === 'message') {
    return resp(200, Object.assign({
      kind: 'message',
      msg: canary.stamp(data.msg, id),
      left: Math.max(0, data.exp - Date.now())
    }, viewsInfo));
  }
  return resp(200, Object.assign({
    kind: 'amount',
    a: data.a,
    m: data.m,
    left: Math.max(0, data.exp - Date.now())
  }, viewsInfo));
};
