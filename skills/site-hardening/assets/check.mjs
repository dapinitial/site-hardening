#!/usr/bin/env node
// check.mjs — the live check. Runs against a deployed site from outside and says what drifted.
//
//   node check.mjs https://example.com [--form /api/contact] [--resolve host,host] [--mail example.com]
//                  [--dkim selector] [--embed /embed] [--limits 6] [--pages /contact,/chess] [--json]
//
//   headers   the six security headers and no server/framework disclosure
//   form      (--form) a cross-site POST is refused (403) and a same-site one reaches validation
//   resolve   (--resolve) every third-party host the page depends on answers (a waitlist posting
//             to a database project that no longer exists looks fine from the page)
//   mail      (--mail) SPF and DMARC records exist on a sending domain (--dkim adds the selector)
//   traps     every hidden-looking form field on / and --pages is named so autofill can't fill it
//             (a trap named company or website catches people, not bots)
//   embed     (--embed) paths meant to be framed by partners don't carry a same-origin frame rule
//   limits    (--limits N) N posts with a rotating forged X-Forwarded-For from this one address
//             still hit a 429. OFF by default: it spends N hits of the form's own caps, so run it
//             after a deploy, not every five minutes.
//
// Exit 1 when anything fails. --json prints one object for a sentinel to diff.
// No dependencies; Node 22+.

import { promises as dns } from 'node:dns';

const args = process.argv.slice(2);
const url = args.find((a) => a.startsWith('http'));
if (!url) { console.error('usage: check.mjs https://site [--form /path] [--resolve a,b] [--mail domain] [--dkim sel] [--embed /path] [--limits N] [--json]'); process.exit(2); }
const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : null; };
const flag = (k) => args.includes(k);
const base = new URL(url);
const results = [];
const add = (check, ok, detail, skipped = false) => results.push({ check, ok, skipped, detail });

const get = async (path, init = {}) => {
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 15_000);
  try { return await fetch(new URL(path, base), { redirect: 'manual', signal: ctrl.signal, ...init }); }
  catch (e) { return { status: 0, headers: new Headers(), error: e.message }; }
  finally { clearTimeout(t); }
};

// ---- headers ----------------------------------------------------------------------------
{
  // Follow redirects: a bare domain that 301s to www carries no headers of its own, and the
  // headers that matter are the ones on the page a visitor lands on.
  const res = await get('/', { redirect: 'follow' });
  if (res.status === 0) add('reachable', false, res.error);
  else {
    const landed = res.url && res.url !== new URL('/', base).href ? ` (landed on ${res.url})` : '';
    add('reachable', res.status < 500, `${res.status}${landed}`);
    const h = res.headers;
    const want = {
      'strict-transport-security': (v) => /max-age=\d{6,}/.test(v),
      'x-content-type-options': (v) => /nosniff/i.test(v),
      'referrer-policy': (v) => v.length > 0,
      'permissions-policy': (v) => v.length > 0,
    };
    for (const [k, test] of Object.entries(want)) { const v = h.get(k); add(`header ${k}`, !!v && test(v), v ?? 'missing'); }
    // report-only counts: it is step 1 of the procedure, and it must run for a week without nagging
    const enforced = h.get('content-security-policy'); const reportOnly = h.get('content-security-policy-report-only');
    const csp = enforced ?? reportOnly;
    add('header content-security-policy', !!csp, csp ? (enforced ? '' : 'report-only: ') + csp.slice(0, 80) + (csp.length > 80 ? '…' : '') : 'missing (a meta CSP on the page is the fallback)');
    const xfo = h.get('x-frame-options'); const fa = csp && /frame-ancestors/.test(csp);
    add('framing', !!xfo || !!fa, xfo ?? (fa ? 'frame-ancestors in CSP' : 'neither X-Frame-Options nor frame-ancestors'));
    const disclose = ['x-powered-by', 'x-aspnet-version'].filter((k) => h.get(k)).map((k) => `${k}: ${h.get(k)}`);
    add('no framework disclosure', disclose.length === 0, disclose.join('; ') || 'none');
  }
}

// ---- form -------------------------------------------------------------------------------
const form = opt('--form');
if (form) {
  const post = (headers, body = '{}') => get(form, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body });
  const cross = await post({ origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' });
  add('form refuses cross-site post', cross.status === 403, `${cross.status}`);
  const same = await post({ origin: base.origin, 'sec-fetch-site': 'same-origin' });
  // An empty body must get past the guard: reaching validation (400/422), a drop that answers like
  // success (200/204), or the form's own rate limit (429) all prove that. Only a 403 here means the
  // guard is refusing our own page. Each run spends one hit of the form's real budget, so this
  // check is for after a deploy, not for a five-minute timer.
  add('form reachable from our own page', [200, 204, 400, 422, 429].includes(same.status), `${same.status}${same.status === 429 ? ' (the form’s own limit; the guard let it through)' : ''}`);
  const n = Number(opt('--limits') ?? 0);
  if (n > 0) {
    const codes = [];
    for (let i = 0; i < n; i++) codes.push((await post({ 'x-forwarded-for': `203.0.113.${i + 1}` })).status);
    add('per-address limit survives a forged address', codes.includes(429), codes.join(' '));
  } else add('per-address limit survives a forged address', true, 'not run (pass --limits N after a deploy)', true);
} else add('form', true, 'no --form given', true);

// ---- resolve ----------------------------------------------------------------------------
for (const host of (opt('--resolve') ?? '').split(',').map((s) => s.trim()).filter(Boolean)) {
  try {
    await dns.lookup(host);
    const res = await (async () => { const c = new AbortController(); const t = setTimeout(() => c.abort(), 10_000); try { return await fetch(`https://${host}/`, { method: 'HEAD', signal: c.signal, redirect: 'manual' }); } finally { clearTimeout(t); } })();
    add(`depends on ${host}`, res.status > 0 && res.status < 500, `${res.status}`);
  } catch (e) { add(`depends on ${host}`, false, e.code ?? e.message); }
}

// ---- mail -------------------------------------------------------------------------------
const mail = opt('--mail');
if (mail) {
  const txt = async (name) => { try { return (await dns.resolveTxt(name)).map((r) => r.join('')); } catch { return []; } };
  const spf = (await txt(mail)).find((r) => /^v=spf1/i.test(r));
  add(`SPF on ${mail}`, !!spf, spf ?? 'missing');
  const dmarc = (await txt(`_dmarc.${mail}`)).find((r) => /^v=DMARC1/i.test(r));
  const monitoring = !!dmarc && /p=none/i.test(dmarc);
  add(`DMARC on ${mail}`, !!dmarc && !monitoring, dmarc ? dmarc + (monitoring ? '  (p=none only monitors; move to quarantine or reject once the reports look clean)' : '') : 'missing');
  const sel = opt('--dkim');
  if (sel) { const d = await txt(`${sel}._domainkey.${mail}`); add(`DKIM ${sel} on ${mail}`, d.some((r) => /v=DKIM1|p=/.test(r)), d.length ? 'present' : 'missing'); }
}

// ---- traps -------------------------------------------------------------------------------
// A honeypot named after something autofill knows (company, website, url...) catches people, not bots:
// their browser or password manager fills it, and the form throws their message away. Learned 2026-12-03.
// Reads the landing page and every --pages path for hidden-looking inputs (tabindex -1, aria-hidden, a
// class like hp/honeypot/trap) and fails on any whose name autofill would fill.
{
  const AUTOFILL = /^(company|organi[sz]ation|org|business|website|web|url|homepage|site|address\d?|street|city|state|zip|postal|country|phone|tel|mobile|fax|email\d?|e-mail|name|first[-_]?name|last[-_]?name|full[-_]?name|title|job[-_]?title)$/i;
  const pages = ['/', ...(opt('--pages') ?? '').split(',').filter(Boolean)];
  const bad = [];
  for (const path of pages) {
    const res = await get(path, { redirect: 'follow' }); if (!res.text) continue;
    const html = await res.text();
    for (const tag of html.match(/<input\b[^>]*>/gi) ?? []) {
      const name = tag.match(/\bname=["']?([^"'\s>]+)/i)?.[1];
      const hidden = /tabindex=["']?-1/i.test(tag) || /aria-hidden=["']?true/i.test(tag) || /class=["'][^"']*\b(hp|honeypot|trap)\b/i.test(tag);
      if (name && hidden && !/type=["']?hidden/i.test(tag) && AUTOFILL.test(name)) bad.push(`${path} name="${name}"`);
    }
  }
  add('honeypots autofill cannot fill', bad.length === 0, bad.length ? `autofill will fill: ${bad.join(', ')} (rename to shield's HONEYPOT, render with honeypotField())` : `${pages.length} page(s) read`);
}

// ---- embed ------------------------------------------------------------------------------
const embed = opt('--embed');
if (embed) {
  const res = await get(embed);
  const xfo = res.headers.get('x-frame-options'); const csp = res.headers.get('content-security-policy') ?? '';
  const blocked = !!xfo || /frame-ancestors\s+'self'|frame-ancestors\s+'none'/.test(csp);
  add(`embed ${embed} stays frameable`, !blocked, xfo ?? (csp.match(/frame-ancestors[^;]*/)?.[0] ?? 'no frame rule'));
}

// ---- report -----------------------------------------------------------------------------
const failed = results.filter((r) => !r.ok && !r.skipped);
if (flag('--json')) console.log(JSON.stringify({ url, at: new Date().toISOString(), ok: failed.length === 0, results }));
else {
  console.log(`${url}`);
  for (const r of results) console.log(`  ${r.skipped ? '–' : r.ok ? '✓' : '✗'} ${r.check}  ${r.detail}`);
  console.log(failed.length ? `${failed.length} failing` : 'all clear');
}
process.exit(failed.length ? 1 : 0);
