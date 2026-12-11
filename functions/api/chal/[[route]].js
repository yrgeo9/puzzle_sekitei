// 石庭ぱずる 今日の挑戦「みんなの記録」: Cloudflare Pages Functions, /api/chal/*
// ウェブサイト版の今日の挑戦で、その日の記録（段ごとの時間）とお名前を集めて、みんなに返す。ログインはない。
// 利用者は端末ごとのランダムな鍵（X-Chal-Key）で見分ける。鍵そのものは保存せず、変換した値（pid）だけを使う。
//
// Cloudflare Pages の設定:
//   DB           D1 データベースのバインディング（表は最初のアクセスで自動で作られる）
//   ADMIN_TOKEN  （任意）管理用の合言葉。16文字以上。これを知っている人だけが記録を除外できる
//
//   GET  /api/chal?day=YYYY-MM-DD   {day, rows:[{id, name, t:{段:秒}, hidden?}], admin}   その日の記録
//   POST /api/chal                  {day, name, t:{段:秒}, h:{段:洞察の回数}}   自分の記録（段ごとに最初の1回だけ受け付ける）
//        時間は「サーバーの時刻で数えた経過時間＋洞察1回につき60秒」（run）より短くしない（端末の時計を戻して時間を縮めることはできない）。
//        おかしな記録でも、エラーは返さず、いつもどおり受け付けたように答える（本人の一覧にはそのまま載る）。ほかの人には見せない：
//          ・始めた時刻が届いていない、または申告の時間が run より START_SLACK 秒を超えて長い（解き終わる直前に /start を送った）段は、
//            疑わしい記録としてその段だけ見せない（chal_shadow）。段ごとの判定は chal_judge に残す（端末ごと、新しい順）
//          ・疑わしい記録が BAN_RUN 回続く、または直近 BAN_WINDOW 回のうち BAN_COUNT 回以上 → その端末をずっと除外（chal_ban。管理の「除外」と同じ）
//        除外された端末やその段の記録は、本人と管理者にだけ見える。
//   POST /api/chal/start            {day, dan}                その段を始めた（サーバーの時刻で、最初の1回だけ覚える）
//   POST /api/chal/name             {day, name}               お名前を変える（その日の記録があるとき）
//   POST /api/chal/hide             {id, hidden}              管理: その人を除外する／戻す（X-Admin-Token）

const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const KEEP_DAYS = 60;                          // 記録は60日で消す
const MIN_SEC = { 1: 5, 2: 8, 3: 8, 4: 12, 5: 8, 6: 12 };   // これより速い記録は受け付けない（段ごと）
const START_SLACK = 15;   // 端末の時間がサーバーで数えた経過時間より長くてよい秒数（通信の遅れのぶん）
const BAN_RUN = 3, BAN_WINDOW = 10, BAN_COUNT = 4;   // 疑わしい記録が3回続く、または直近10回のうち4回以上で、その端末をずっと除外
const PER_KEY = 30, PER_IP = 120;              // 1日に受け付ける書き込みの回数
const MAX_BODY = 4096;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}
const dayOf = ms => new Date(ms).toISOString().slice(0, 10);
// 端末の暦で数えるので、世界のどこかで「今日」でありうる日（UTC の前日・当日・翌日）だけを受け付ける
const daysNow = (now = Date.now()) => [dayOf(now - 864e5), dayOf(now), dayOf(now + 864e5)];
// 読むだけなら昨日のランキング用にもう1日前まで（端末の日付が日本時間でも、UTCで2日前になることがある）
const daysRead = (now = Date.now()) => [dayOf(now - 2 * 864e5), ...daysNow(now)];
// 書き込みは日本時間の今日まで（端末の日付やタイムゾーンを進めて、明日の庭の記録を先に作ることはできない）
const canWrite = (day, now = Date.now()) => daysNow(now).includes(day) && day <= dayOf(now + 9 * 36e5);
// 洞察の回数: 段ごとに 0〜999 の整数
const cleanHints = h => { const o = {}; if (h && typeof h === 'object') for (const k of ['1', '2', '3', '4', '5', '6']) if (Number.isInteger(h[k]) && h[k] >= 0 && h[k] < 1000) o[k] = h[k]; return o; };

// ---- お名前の点検（ゲーム側の chalNameCheck と同じ考え方）。だめなら '' にして、ゲーム側が自動の名前を出す
const NG = ['しね', 'ころす', 'ころせ', 'きちがい', 'ちんこ', 'ちんぽ', 'まんこ', 'おっぱい', 'せっくす', 'えろ', 'ふぇら', 'れいぷ', 'やりまん', 'やりちん',
  'ぶす', 'でぶ', 'はげ', 'ばか', 'あほ', 'くず', 'かたわ', 'めくら', 'つんぼ', 'うんこ', 'しょうがいしゃ',
  '死ね', '氏ね', '殺す', '殺せ', '糞', '障害者', '池沼', '基地外', '売春', '強姦', '淫', '痴漢', '自殺', '部落',
  'fuck', 'shit', 'bitch', 'dick', 'cock', 'pussy', 'cunt', 'nigg', 'fag', 'rape', 'porn', 'sex', 'nazi', 'hitler', 'whore', 'slut', 'asshole', 'penis', 'vagina',
  '運営', '管理者', '管理人', '公式', '石庭ぱずる', 'admin', 'official', 'moderator'];
const fold = t => String(t).normalize('NFKC').toLowerCase().replace(/[ァ-ヶ]/g, c => String.fromCharCode(c.charCodeAt(0) - 96)).replace(/[\s・ー_\-]/g, '');
export function cleanName(raw) {
  if (typeof raw !== 'string') return '';
  const name = raw.normalize('NFKC').replace(/[\u0000-\u001f\u007f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, '').replace(/\s+/g, ' ').trim();
  const len = [...name].length;
  if (len < 2 || len > 12 || /@|\.[a-z]/i.test(name)) return '';
  if (!/^[\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Han}A-Za-z0-9ー・_\- ]+$/u.test(name)) return '';
  if ((name.match(/[0-9]/g) || []).length > 4) return '';
  const f = fold(name);
  if (/https?|www|com$|insta|twitter|tiktok/.test(f) || NG.some(w => f.includes(fold(w)))) return '';
  return name;
}
// 段ごとの時間: 1〜6 の段、整数の秒、段ごとの下限以上（23:59:59 を超える分は 23:59:59 として扱う）
export function cleanTimes(t) {
  const o = {};
  if (!t || typeof t !== 'object') return o;
  for (const k of ['1', '2', '3', '4', '5', '6']) {
    const v = t[k];
    if (Number.isInteger(v) && v >= MIN_SEC[k]) o[k] = Math.min(v, 86399);   // a day or more counts as 23:59:59
  }
  return o;
}

let ready = false;
async function db(env) {
  // DB, or any other D1 binding (ASSETS is Cloudflare's own file server: it answers to any method name, so it is skipped)
  const D = env.DB || Object.entries(env).find(([k, v]) => k !== 'ASSETS' && v && typeof v === 'object' && typeof v.prepare === 'function' && typeof v.batch === 'function' && typeof v.fetch !== 'function')?.[1];
  if (!D) { const e = new Error('no db'); e.names = Object.keys(env).filter(k => k !== 'ADMIN_TOKEN'); throw e; }
  if (!ready) {
    await D.batch([
      D.prepare('CREATE TABLE IF NOT EXISTS chal (day TEXT NOT NULL, pid TEXT NOT NULL, name TEXT NOT NULL, t TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY (day, pid))'),
      D.prepare('CREATE TABLE IF NOT EXISTS chal_ban (pid TEXT PRIMARY KEY, at INTEGER NOT NULL)'),
      D.prepare('CREATE TABLE IF NOT EXISTS chal_rate (k TEXT PRIMARY KEY, day TEXT NOT NULL, n INTEGER NOT NULL)'),
      D.prepare('CREATE TABLE IF NOT EXISTS chal_judge (pid TEXT NOT NULL, day TEXT NOT NULL, dan TEXT NOT NULL, bad INTEGER NOT NULL, at INTEGER NOT NULL)'),
      D.prepare('CREATE INDEX IF NOT EXISTS chal_judge_pid ON chal_judge (pid, at)'),
      D.prepare('CREATE TABLE IF NOT EXISTS chal_shadow (day TEXT NOT NULL, pid TEXT NOT NULL, dan TEXT NOT NULL, PRIMARY KEY (day, pid, dan))'),
      D.prepare('CREATE TABLE IF NOT EXISTS chal_start (day TEXT NOT NULL, pid TEXT NOT NULL, dan TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY (day, pid, dan))'),
    ]);
    ready = true;
  }
  return D;
}

async function readJson(request) {
  if (!(request.headers.get('Content-Type') || '').startsWith('application/json')) return null;
  const t = await request.text();
  if (t.length > MAX_BODY) return null;
  try { const v = JSON.parse(t); return v && typeof v === 'object' ? v : null; } catch (e) { return null; }
}
// 端末の鍵 → pid（公開してもよい、元に戻せない値）。ゲーム側も同じ計算で自分の id を知る
const pidOf = key => typeof key === 'string' && /^[A-Za-z0-9_-]{22,64}$/.test(key) ? sha('sekitei-chal:' + key).then(h => h.slice(0, 24)) : null;
const isAdmin = (request, env) => {
  const tok = String(env.ADMIN_TOKEN || ''), got = request.headers.get('X-Admin-Token') || '';
  if (tok.length < 16 || got.length !== tok.length) return false;
  let d = 0; for (let i = 0; i < tok.length; i++) d |= tok.charCodeAt(i) ^ got.charCodeAt(i);
  return d === 0;
};
// 1日の書き込み回数（鍵ごと・接続元ごと）。接続元は、その日だけの塩で変換した値にしてから数える
async function overLimit(D, day, keys) {
  for (const [k, max] of keys) {
    const row = await D.prepare('INSERT INTO chal_rate (k, day, n) VALUES (?1, ?2, 1) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN chal_rate.day = ?2 THEN chal_rate.n + 1 ELSE 1 END, day = ?2 RETURNING n')
      .bind(k, day).first();
    if (row && row.n > max) return true;
  }
  return false;
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url), route = url.pathname.replace(/^\/api\/chal\/?/, '').replace(/\/$/, ''), m = request.method;
  if (m !== 'GET' && m !== 'HEAD' && request.headers.get('Origin') !== url.origin) return json({ error: 'origin' }, 403);
  try {
    const D = await db(env), admin = isAdmin(request, env), today = dayOf(Date.now());

    if (route === '' && m === 'GET') {
      const day = url.searchParams.get('day');
      if (!DAY.test(day || '') || !daysRead().includes(day)) return json({ error: 'day' }, 400);
      const res = await D.prepare('SELECT c.pid, c.name, c.t, b.pid AS ban FROM chal c LEFT JOIN chal_ban b ON b.pid = c.pid WHERE c.day = ?1 ORDER BY c.at LIMIT 2000').bind(day).all();
      const sh = await D.prepare('SELECT pid, dan FROM chal_shadow WHERE day = ?1').bind(day).all();
      const shadow = {};
      for (const r of sh.results || []) (shadow[r.pid] = shadow[r.pid] || []).push(r.dan);
      const me = await pidOf(request.headers.get('X-Chal-Key'));   // the player's own record is always shown to them as it is
      const rows = [];
      for (const r of res.results || []) {
        const self = r.pid === me;
        if (r.ban && !admin && !self) continue;
        const o = { id: r.pid, name: r.name, t: JSON.parse(r.t) };
        if (!admin && !self && shadow[r.pid]) { for (const k of shadow[r.pid]) delete o.t[k]; if (!Object.keys(o.t).length) continue; }
        if (r.ban && admin) o.hidden = true;
        if (admin && shadow[r.pid]) o.shadow = shadow[r.pid];
        rows.push(o);
      }
      return json({ day, rows, admin });
    }

    if (route === 'hide' && m === 'POST') {
      if (!admin) return json({ error: 'admin' }, 403);
      const b = await readJson(request);
      if (!b || typeof b.id !== 'string' || !/^[0-9a-f]{24}$/.test(b.id)) return json({ error: 'body' }, 400);
      if (b.hidden) await D.prepare('INSERT INTO chal_ban (pid, at) VALUES (?1, ?2) ON CONFLICT(pid) DO NOTHING').bind(b.id, Date.now()).run();
      else await D.prepare('DELETE FROM chal_ban WHERE pid = ?1').bind(b.id).run();
      return json({ ok: true });
    }

    if ((route === '' || route === 'name' || route === 'start') && m === 'POST') {
      const pid = await pidOf(request.headers.get('X-Chal-Key'));
      if (!pid) return json({ error: 'key' }, 400);
      const b = await readJson(request);
      if (!b || !DAY.test(b.day || '') || !canWrite(b.day)) return json({ error: 'day' }, 400);
      const ip = request.headers.get('CF-Connecting-IP') || '';
      const ipk = 'ip:' + (await sha(today + ':' + ip + ':' + (env.ADMIN_TOKEN || 'sekitei'))).slice(0, 32);
      if (await overLimit(D, today, [['key:' + pid, PER_KEY], [ipk, PER_IP]])) return json({ error: 'limit' }, 429);
      const name = cleanName(b.name), now = Date.now();
      if (route === 'start') {
        const dan = String(b.dan);
        if (!/^[1-6]$/.test(dan)) return json({ error: 'dan' }, 400);
        await D.prepare('INSERT INTO chal_start (day, pid, dan, at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(day, pid, dan) DO NOTHING').bind(b.day, pid, dan, now).run();
        const r = await D.prepare('SELECT at FROM chal_start WHERE day = ?1 AND pid = ?2 AND dan = ?3').bind(b.day, pid, dan).first();
        return json({ ok: true, at: r ? r.at : now, now });
      }
      const row = await D.prepare('SELECT t FROM chal WHERE day = ?1 AND pid = ?2').bind(b.day, pid).first();
      if (route === 'name') {
        if (row) await D.prepare('UPDATE chal SET name = ?3 WHERE day = ?1 AND pid = ?2').bind(b.day, pid, name).run();
        return json({ ok: true, id: pid });
      }
      // 段ごとに最初の記録だけ（あとから速い時間で上書きはできない）
      const t = { ...(row ? JSON.parse(row.t) : {}) }, add = cleanTimes(b.t), hints = cleanHints(b.h);
      // the server's own count from the start it was told of: the time is never shorter than that (plus 60 s for each 洞察)
      const st = await D.prepare('SELECT dan, at FROM chal_start WHERE day = ?1 AND pid = ?2').bind(b.day, pid).all();
      const began = {}, quiet = [];
      for (const r of st.results || []) began[r.dan] = r.at;
      const judged = [];
      for (const k in add) {
        if (k in t) continue;   // already kept: the first one stays
        if (!(k in began)) { t[k] = add[k]; quiet.push(k); judged.push([k, 1]); continue; }   // no start for this 段: kept, shown only to the player
        const run = Math.floor((now - began[k]) / 1000) + 60 * (hints[k] || 0);   // each 洞察 adds 60 s on the device too
        const bad = add[k] > run + START_SLACK;   // the start was sent after the 段 was begun
        if (bad) quiet.push(k);
        judged.push([k, bad ? 1 : 0]);
        t[k] = Math.min(86399, Math.max(add[k], run));
      }
      if (!Object.keys(t).length) return json({ error: 'times' }, 400);
      // no error either way: the player is not told
      for (const k of quiet) await D.prepare('INSERT INTO chal_shadow (day, pid, dan) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING').bind(b.day, pid, k).run();
      for (const [k, bad] of judged) await D.prepare('INSERT INTO chal_judge (pid, day, dan, bad, at) VALUES (?1, ?2, ?3, ?4, ?5)').bind(pid, b.day, k, bad, now).run();
      if (quiet.length) {
        const last = (await D.prepare('SELECT bad FROM chal_judge WHERE pid = ?1 ORDER BY at DESC, rowid DESC LIMIT ?2').bind(pid, BAN_WINDOW).all()).results || [];
        const run3 = last.length >= BAN_RUN && last.slice(0, BAN_RUN).every(r => r.bad), many = last.filter(r => r.bad).length >= BAN_COUNT;
        if (run3 || many) await D.prepare('INSERT INTO chal_ban (pid, at) VALUES (?1, ?2) ON CONFLICT(pid) DO NOTHING').bind(pid, now).run();
      }
      await D.prepare('INSERT INTO chal (day, pid, name, t, at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(day, pid) DO UPDATE SET name = excluded.name, t = excluded.t')
        .bind(b.day, pid, name, JSON.stringify(t), now).run();
      // ときどき古いものを片づける（記録は60日、回数の数え表は2日）
      if (Math.random() < 0.05) {
        await D.batch([
          D.prepare('DELETE FROM chal WHERE day < ?1').bind(dayOf(now - KEEP_DAYS * 864e5)),
          D.prepare('DELETE FROM chal_rate WHERE day < ?1').bind(dayOf(now - 2 * 864e5)),
          D.prepare('DELETE FROM chal_start WHERE day < ?1').bind(dayOf(now - 3 * 864e5)),
          D.prepare('DELETE FROM chal_shadow WHERE day < ?1').bind(dayOf(now - KEEP_DAYS * 864e5)),
          D.prepare('DELETE FROM chal_judge WHERE day < ?1').bind(dayOf(now - KEEP_DAYS * 864e5)),
        ]);
      }
      return json({ ok: true, id: pid, t });
    }
    return json({ error: 'not found' }, 404);
  } catch (e) {
    // 'nodb': the D1 binding is not reaching this deployment (Cloudflare Pages の設定 → バインディング, 本番環境)
    console.error('chal', e && e.message);
    if (e && e.message === 'no db') return json({ error: 'nodb', bindings: e.names }, 500);   // names only, to see what the binding is called
    return json({ error: 'server' }, 500);
  }
}
