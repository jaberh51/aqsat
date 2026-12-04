// بصمة تتبّع داخل نص الرسالة: لكل رابط رمز رقمي (0–4095) مشتق من رقم الرابط، يُرمَّز في
// نص الرسالة المعروض للزبون بإدراج "تطويل" (ـ) بين حروف عربية متصلة في مواضع محددة.
// إن تسرّب نص الرسالة (لقطة شاشة أو نسخ)، يمكن استخراج الرمز منه ومطابقته مع الرمز
// الذي دوّنه المحل عند إنشاء الرابط. المحتوى المعروض لا يتغيّر عمليًا إلا بتمديد بصري بسيط.
//
// حدود صريحة: تحتاج الرسالة إلى عدد كافٍ من الحروف العربية المتصلة (6 مواضع على الأقل،
// وكلما زادت زادت الدقة حتى 12 خانة)، وإلا لا تُضاف بصمة. ويمكن لمن يعرف الفكرة أن يحذف
// التطويل يدويًا قبل تسريب النص.
const crypto = require('crypto');

const TATWEEL = 'ـ';
// حروف تتصل بما يليها
const JOINERS = new Set([...'بتثجحخسشصضطظعغفقكلمنهيئ']);
const ARABIC_LETTER = /[ء-ي]/;
const LAM_ALEF_NEXT = new Set([...'اأإآ']);
const MAX_BITS = 12;
const MIN_SITES = 6;

function tagFor(id) {
  const hex = crypto.createHash('sha256').update(String(id)).digest('hex');
  return parseInt(hex.slice(0, 3), 16); // 0..4095
}

function stripTatweel(text) {
  return String(text).split(TATWEEL).join('');
}

// المواضع التي يصح إدراج تطويل بعدها في النص الأصلي (بلا تطويل)
function sitesOf(base) {
  const out = [];
  for (let i = 0; i < base.length - 1; i++) {
    const c = base[i];
    const n = base[i + 1];
    if (!JOINERS.has(c)) continue;
    if (!ARABIC_LETTER.test(n)) continue;
    if (c === 'ل' && LAM_ALEF_NEXT.has(n)) continue; // لا نكسر لام-ألف
    out.push(i);
  }
  return out;
}

function chosenSites(base) {
  const P = sitesOf(base);
  if (P.length < MIN_SITES) return [];
  const n = Math.min(MAX_BITS, P.length);
  const chosen = [];
  for (let j = 0; j < n; j++) chosen.push(P[Math.floor((j * P.length) / n)]);
  return chosen;
}

// يُرجع النص مختومًا برمز الرابط (أو النص كما هو إن لم تتوفر مواضع كافية)
function stamp(text, id) {
  const base = stripTatweel(text);
  const sites = chosenSites(base);
  if (!sites.length) return base;
  const tag = tagFor(id);
  const withTatweel = new Set();
  sites.forEach((pos, j) => {
    if ((tag >> (MAX_BITS - 1 - j)) & 1) withTatweel.add(pos);
  });
  let out = '';
  for (let i = 0; i < base.length; i++) {
    out += base[i];
    if (withTatweel.has(i)) out += TATWEEL;
  }
  return out;
}

// يستخرج البصمة من نص مسرَّب: { bits: عدد الخانات المتاحة، value: قيمة الخانات العليا }
// مطابقة رمز تتبع t مع النتيجة: (t >> (12 - bits)) === value
function decode(text) {
  const base = stripTatweel(text);
  const sites = chosenSites(base);
  if (!sites.length) return null;
  // أي مواضع فيها تطويل في النص المسرَّب؟ نبني خريطة من فهرس الحرف في base إلى وجود تطويل
  const has = new Set();
  let bi = -1;
  const s = String(text);
  for (let i = 0; i < s.length; i++) {
    if (s[i] === TATWEEL) { if (bi >= 0) has.add(bi); }
    else bi++;
  }
  let value = 0;
  sites.forEach((pos) => { value = (value << 1) | (has.has(pos) ? 1 : 0); });
  return { bits: sites.length, value };
}

function matches(tag, decoded) {
  if (!decoded) return false;
  return (tag >> (MAX_BITS - decoded.bits)) === decoded.value;
}

module.exports = { tagFor, stamp, decode, matches, stripTatweel, MIN_SITES, MAX_BITS };
