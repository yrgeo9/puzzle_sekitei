// 石庭ぱずる ログイン: Cloudflare Pages Functions, /api/*
// Google アカウントでログインして、記録をサーバーにも保存し、ほかの端末に引き継ぐ。
// Google に求める範囲は openid だけ（メールアドレス・名前・プロフィール画像は求めない）。受け取るのはアカウントの識別子（sub）だけで、
// それも SHA-256 で変換した値にしてから使う。ページに Google のスクリプトは読み込まない（ログインのときだけ Google の画面へ移る）。
//
// Cloudflare Pages の設定:
//   GOOGLE_CLIENT_ID      Google Cloud で作った OAuth クライアント ID（ウェブ アプリケーション）
//   GOOGLE_CLIENT_SECRET  そのクライアント シークレット
//   SESSION_SECRET        ログイン状態の署名に使う、32文字以上のランダムな文字列（変えると全員ログアウト）
//   D1 のバインディング   名前は問わない（DB でなくてよい）。表は最初のアクセスで自動で作られる
//
// ログインを受け付けるのは OPEN_AT（2026年12月3日 0時・日本時間）から。それまでは /api/config だけが答える（設定の確認用）
//
//   GET    /api/config            {ready}        ログインが使えるか（設定がそろっていなければ false）
//   GET    /api/me                {signedIn}
//   GET    /api/google/start      Google のログイン画面へ（state・PKCE・nonce を短い Cookie に入れる）。?to=en なら英語版（/en/）へ戻す
//   GET    /api/google/callback   Google から戻る → ログイン状態の Cookie → /?login=ok（失敗は /?login=error）
//   POST   /api/logout
//   GET    /api/records           {data, updated}
//   PUT    /api/records           {data}
//   DELETE /api/account                           サーバーの記録を消す（ログインはそのまま）

const OPEN_AT = Date.parse('2026-12-03T00:00:00+09:00');   // 利用規約・プライバシーポリシーの改定が効力を生じる時刻
const COOKIE = 'sk_session', FLOW = 'sk_oauth', SESSION_DAYS = 30, FLOW_MIN = 10, MAX_BODY = 65536;
const AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const ISSUERS = ['accounts.google.com', 'https://accounts.google.com'];
const enc = new TextEncoder();

const b64uEnc = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64uDec = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
const b64uJson = s => JSON.parse(new TextDecoder().decode(b64uDec(s)));
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const random = n => b64uEnc(crypto.getRandomValues(new Uint8Array(n)));

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
  });
}
function redirect(to, cookies = []) {
  const h = new Headers({ Location: to, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
  for (const c of cookies) h.append('Set-Cookie', c);
  return new Response(null, { status: 302, headers: h });
}

// ---- Google の公開鍵（ID トークンの署名確認用）。Cache-Control の期間だけ使い回す
let jwks = null, jwksUntil = 0;
async function googleKeys(force) {
  if (!force && jwks && Date.now() < jwksUntil) return jwks;
  const r = await fetch(JWKS_URL);
  if (!r.ok) throw new Error('jwks ' + r.status);
  const age = +((/max-age=(\d+)/.exec(r.headers.get('Cache-Control') || '') || [0, 3600])[1]);
  jwks = (await r.json()).keys || [];
  jwksUntil = Date.now() + Math.min(age, 86400) * 1000;
  return jwks;
}

// Google の ID トークン（RS256 の JWT）を確かめて sub を返す。だめなら null。ほかの項目（あっても）は読まずに捨てる
export async function verifyIdToken(token, clientId, nonce, now = Date.now()) {
  if (typeof token !== 'string' || token.length > 8192) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  let head, body;
  try { head = b64uJson(parts[0]); body = b64uJson(parts[1]); } catch (e) { return null; }
  if (head.alg !== 'RS256' || !head.kid) return null;
  let jwk = (await googleKeys()).find(k => k.kid === head.kid);
  if (!jwk) jwk = (await googleKeys(true)).find(k => k.kid === head.kid);   // 鍵が入れ替わった直後
  if (!jwk) return null;
  const key = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64uDec(parts[2]), enc.encode(parts[0] + '.' + parts[1]));
  if (!ok) return null;
  if (!ISSUERS.includes(body.iss) || body.aud !== clientId) return null;
  if (typeof body.exp !== 'number' || body.exp * 1000 < now - 60000) return null;
  if (!nonce || body.nonce !== nonce) return null;
  if (typeof body.sub !== 'string' || !body.sub) return null;
  return body.sub;
}

// ---- 署名つきの小さな値（ログイン状態と、ログインの途中の state など）
const hmacKey = secret => crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
async function seal(obj, secret) {
  const p = b64uEnc(enc.encode(JSON.stringify(obj)));
  return p + '.' + b64uEnc(await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(p)));
}
async function unseal(request, name, secret, now = Date.now()) {
  const m = new RegExp('(?:^|;\\s*)' + name + '=([A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+)').exec(request.headers.get('Cookie') || '');
  if (!m) return null;
  const [p, s] = m[1].split('.');
  try {
    if (!await crypto.subtle.verify('HMAC', await hmacKey(secret), b64uDec(s), enc.encode(p))) return null;
    const v = b64uJson(p);
    return v && typeof v.e === 'number' && v.e * 1000 > now ? v : null;
  } catch (e) { return null; }
}
const cookie = (name, value, path, maxAge) => `${name}=${value}; Path=${path}; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const sessionCookie = v => cookie(COOKIE, v, '/api', SESSION_DAYS * 86400);
const clearSession = cookie(COOKIE, '', '/api', 0);
const clearFlow = cookie(FLOW, '', '/api/google', 0);
async function readSession(request, secret) {
  const v = await unseal(request, COOKIE, secret);
  return v && typeof v.u === 'string' ? v.u : null;
}
// 利用者ID: Google の sub そのものは保存せず、変換した値だけを使う
const userId = async sub => hex(await crypto.subtle.digest('SHA-256', enc.encode('sekitei:' + sub)));

// ---- 記録の形を確かめ、知らない項目は捨てる（ページの localStorage と同じ形）
//   rec      {"6:0": {n, best, t, m}, …}  記録（解いた数・最短時間・平均のための合計時間 t と、その庭の数 m）
//   open     {eight, ten, toro, hard, c10, ct}   選べるようになった庭の様式
//   chal     {day, r: {段: {st, done}}}   今日の庭：今日の庭状況
//   chalHist {日付: {段: {sec, h, rank, n}}}   今日の庭：これまでの記録（60日）
//   chalName 今日の庭：お名前（空なら自動の名前）
const int = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi ? v : null;
const DAY = /^\d{4}-\d{2}-\d{2}$/, DANS = ['1', '2', '3', '4', '5', '6'], OPEN_KEYS = ['eight', 'ten', 'toro', 'hard', 'c10', 'ct'];
export function cleanData(d) {
  const out = { rec: {}, open: {}, chal: null, chalHist: {}, chalName: '' };
  if (!d || typeof d !== 'object') return out;
  if (d.rec && typeof d.rec === 'object') {
    for (const [id, r] of Object.entries(d.rec)) {
      if (!/^(6|8|10):[01](:t)?$/.test(id) || !r || typeof r !== 'object') continue;
      const n = int(r.n, 0, 1e6);
      if (n === null) continue;
      out.rec[id] = { n, best: r.best === null ? null : int(r.best, 0, 1e7) };
      const m = int(r.m, 1, 1e6), t = int(r.t, 0, 1e11);   // 平均クリア時間（v3.1.9 から）
      if (m !== null && t !== null) { out.rec[id].m = m; out.rec[id].t = t; }
    }
  }
  if (d.open && typeof d.open === 'object') for (const k of OPEN_KEYS) if (d.open[k] === true) out.open[k] = true;
  const c = d.chal;
  if (c && typeof c === 'object' && typeof c.day === 'string' && DAY.test(c.day) && c.r && typeof c.r === 'object') {
    const r = {};
    for (const k of DANS) { const v = c.r[k]; if (v && typeof v === 'object') { r[k] = { st: v.st ? 1 : 0, done: v.done ? 1 : 0 }; if (v.gave && v.done) r[k].gave = 1;
        // 今日の庭: when the 段 was begun (the time counts from it on every device)
        if (Number.isInteger(v.t0) && v.t0 > 1.6e12 && v.t0 < Date.now() + 864e5) r[k].t0 = v.t0; } }
    out.chal = { day: c.day, r };
  }
  if (d.chalHist && typeof d.chalHist === 'object') {
    for (const day of Object.keys(d.chalHist).filter(k => DAY.test(k)).sort().slice(-70)) {
      const src = d.chalHist[day];
      if (!src || typeof src !== 'object') continue;
      const o = {};
      for (const k of DANS) {
        const v = src[k];
        if (!v || typeof v !== 'object' || int(v.sec, 0, 1e7) === null) continue;
        o[k] = { sec: v.sec, h: int(v.h, 0, 1e4) || 0 };
        if (int(v.rank, 1, 1e7) !== null && int(v.n, 1, 1e7) !== null) { o[k].rank = v.rank; o[k].n = v.n; }
      }
      if (Object.keys(o).length) out.chalHist[day] = o;
    }
  }
  if (typeof d.chalName === 'string') out.chalName = d.chalName.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, '').trim().slice(0, 24);
  return out;
}

// DB、またはほかの名前の D1 バインディング（ASSETS は Cloudflare のファイル配信で、どんな名前の関数にも答えるので除く）
const d1 = env => env.DB || Object.entries(env).find(([k, v]) => k !== 'ASSETS' && v && typeof v === 'object' && typeof v.prepare === 'function' && typeof v.batch === 'function' && typeof v.fetch !== 'function')?.[1] || null;
let tableReady = false;
async function db(env) {
  const D = d1(env);
  if (!tableReady) {
    await D.prepare('CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL)').run();
    tableReady = true;
  }
  return D;
}

async function readJson(request) {
  if (!(request.headers.get('Content-Type') || '').startsWith('application/json')) return null;
  const t = await request.text();
  if (t.length > MAX_BODY) return null;
  try { return JSON.parse(t); } catch (e) { return null; }
}

const sha256 = async s => b64uEnc(await crypto.subtle.digest('SHA-256', enc.encode(s)));

export async function onRequest({ request, env }) {
  const url = new URL(request.url), route = url.pathname.replace(/^\/api\/?/, '').replace(/\/$/, ''), m = request.method;
  const secret = String(env.SESSION_SECRET || '');
  const ready = !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET && secret.length >= 32 && !!d1(env));
  // 書き込みは同じサイトのページからだけ（Origin を確かめる。Cookie も SameSite=Lax）
  if (m !== 'GET' && m !== 'HEAD' && request.headers.get('Origin') !== url.origin) return json({ error: 'origin' }, 403);
  const callback = url.origin + '/api/google/callback';
  try {
    if (route === 'config' && m === 'GET') return json({ ready });
    if (!ready) return json({ error: 'not configured' }, 503);
    if (Date.now() < OPEN_AT) return route.startsWith('google/') ? redirect('/?login=error') : json({ error: 'not yet' }, 403);

    // ---- Google のログイン画面へ。求める範囲は openid だけ
    if (route === 'google/start' && m === 'GET') {
      const state = random(24), verifier = random(48), nonce = random(24);
      const en = url.searchParams.get('to') === 'en';   // the English page (/en/): back there
      const flow = await seal({ s: state, v: verifier, n: nonce, e: Math.floor(Date.now() / 1000) + FLOW_MIN * 60, ...(en ? { r: 'en' } : {}) }, secret);
      const q = new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID, redirect_uri: callback, response_type: 'code', scope: 'openid',
        state, nonce, code_challenge: await sha256(verifier), code_challenge_method: 'S256', prompt: 'select_account',
      });
      return redirect(AUTH_URL + '?' + q, [cookie(FLOW, flow, '/api/google', FLOW_MIN * 60)]);
    }
    // ---- Google から戻ったところ: code を ID トークンに換えて確かめ、ログイン状態にする
    if (route === 'google/callback' && m === 'GET') {
      const flow = await unseal(request, FLOW, secret), code = url.searchParams.get('code');
      const home = flow && flow.r === 'en' ? '/en/' : '/';
      const fail = () => redirect(home + '?login=error', [clearFlow]);
      if (!flow || !code || url.searchParams.get('state') !== flow.s) return url.searchParams.get('error') ? redirect(home + '?login=cancel', [clearFlow]) : fail();
      const r = await fetch(TOKEN_URL, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET,
          redirect_uri: callback, grant_type: 'authorization_code', code_verifier: flow.v,
        }),
      });
      if (!r.ok) return fail();
      const t = await r.json();   // access_token もあるが使わない（Google の API は呼ばない）
      const sub = await verifyIdToken(t && t.id_token, env.GOOGLE_CLIENT_ID, flow.n);
      if (!sub) return fail();
      const v = await seal({ u: await userId(sub), e: Math.floor(Date.now() / 1000) + SESSION_DAYS * 86400 }, secret);
      return redirect(home + '?login=ok', [clearFlow, sessionCookie(v)]);
    }

    const uid = await readSession(request, secret);
    if (route === 'me' && m === 'GET') return json({ signedIn: !!uid });
    if (route === 'logout' && m === 'POST') return json({ ok: true });
    if (!uid) return json({ error: 'signed out' }, 401, { 'Set-Cookie': clearSession });

    if (route === 'records' && m === 'GET') {
      const row = await (await db(env)).prepare('SELECT data, updated FROM records WHERE id = ?1').bind(uid).first();
      return json({ data: row ? cleanData(JSON.parse(row.data)) : null, updated: row ? row.updated : 0 });
    }
    if (route === 'records' && m === 'PUT') {
      const body = await readJson(request);
      if (!body || typeof body.data !== 'object') return json({ error: 'body' }, 400);
      const data = cleanData(body.data), now = Date.now();
      await (await db(env)).prepare('INSERT INTO records (id, data, updated) VALUES (?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated = excluded.updated')
        .bind(uid, JSON.stringify(data), now).run();
      return json({ ok: true, updated: now });
    }
    if (route === 'account' && m === 'DELETE') {
      await (await db(env)).prepare('DELETE FROM records WHERE id = ?1').bind(uid).run();
      return json({ ok: true });
    }
    return json({ error: 'not found' }, 404);
  } catch (e) {
    return route.startsWith('google/') ? redirect('/?login=error', [clearFlow]) : json({ error: 'server' }, 500);
  }
}
