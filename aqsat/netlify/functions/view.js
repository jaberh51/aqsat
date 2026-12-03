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

exports.handler = async (event) => {
  const qs = event.queryStringParameters || {};
  const id = qs.id || '';
  const token = (qs.t || '').trim();
  if (!/^[A-Za-z0-9_-]{6,24}$/.test(id)) return resp(410, { error: 'gone' });
  if (!/^[A-Za-z0-9_-]{10,64}$/.test(token)) return resp(400, { error: 'notoken' });

  let data;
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
  } catch (e) { return resp(503, { error: 'unavailable' }); }

  // البيانات القديمة (قبل إضافة خيار "رسالة نصية") لا تحمل حقل kind إطلاقًا —
  // تُعامَل كـ"مبلغ" افتراضيًا للتوافق الخلفي.
  if (data.kind === 'message') {
    return resp(200, {
      kind: 'message',
      msg: data.msg,
      left: Math.max(0, data.exp - Date.now())
    });
  }
  return resp(200, {
    kind: 'amount',
    a: data.a,
    m: data.m,
    left: Math.max(0, data.exp - Date.now())
  });
};
