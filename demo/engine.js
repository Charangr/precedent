// Precedent engine, browser port. Rule data (D) is exported verbatim from the Python engine.
function makeEngine(D) {
  const rx = (p, f = "") => { p = p.replace(/\(\?P</g, "(?<"); try { return new RegExp(p, f + "u"); } catch (e) { return new RegExp(p, f); } };
  const SEV = D.sev;

  // ---------- text views ----------
  const ZW = /[​‌‍⁠﻿­]/g;
  const LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i" };
  const normalise = (t) => t.normalize("NFKC").replace(ZW, "").replace(/\s+/g, " ").trim();
  const printable = (s) => s.length ? [...s].filter((c) => { const n = c.codePointAt(0); return n >= 32 && n !== 127 && !(n >= 0x80 && n < 0xa0); }).length / [...s].length : 0;
  const utf8 = (bytes) => { try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch (e) { return null; } };
  const ok = (s) => s !== null && printable(s) > 0.9 && /[a-zA-Z]{3}/.test(s);
  function b64(tok) {
    const padded = tok + "=".repeat((4 - tok.length % 4) % 4);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(padded)) return null;
    try { const bin = atob(padded); const s = utf8(Uint8Array.from(bin, (c) => c.charCodeAt(0))); return ok(s) ? s : null; } catch (e) { return null; }
  }
  function hex(tok) { const s = utf8(Uint8Array.from(tok.match(/../g), (h) => parseInt(h, 16))); return ok(s) ? s : null; }
  const rot13 = (s) => s.replace(/[a-zA-Z]/g, (c) => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - b + 13) % 26 + b); });
  function views(text) {
    const base = normalise(text), out = { original: base };
    const leet = [...base.toLowerCase()].map((c) => LEET[c] ?? c).join("");
    if (leet !== base.toLowerCase()) out.leet = leet;
    out.rot13 = rot13(base);
    const d64 = [...base.matchAll(/\b[A-Za-z0-9+/]{16,}={0,2}/g)].map((m) => b64(m[0])).filter(Boolean);
    if (d64.length) out.base64 = d64.join(" ");
    const dhex = [...base.matchAll(/\b(?:[0-9a-fA-F]{2}){8,}\b/g)].map((m) => hex(m[0])).filter(Boolean);
    if (dhex.length) out.hex = dhex.join(" ");
    return out;
  }


  // ---------- typo tolerance (mirror of app/core/fuzzy.py) ----------
  const FZ_PROT = new Set(D.fz_protected);
  function osa(a, b, cap = 3) {
    if (Math.abs(a.length - b.length) > cap) return cap + 1;
    let prev2 = null, prev = Array.from({ length: b.length + 1 }, (_, j) => j);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) cur[j] = Math.min(cur[j], prev2[j - 2] + 1);
      }
      prev2 = prev; prev = cur;
    }
    return prev[b.length];
  }
  function correctWord(word) {
    const w = word.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(D.fz_variants, w)) return D.fz_variants[w];
    if (FZ_PROT.has(w) || w.length < 5 || !/^[a-z]+$/.test(w)) return null;
    const limit = w.length <= 7 ? 1 : 2; let best = null, bestD = limit + 1;
    for (const v of D.fz_vocab) { if (v[0] !== w[0] || Math.abs(v.length - w.length) > limit) continue; const d = osa(w, v, limit); if (d < bestD) { best = v; bestD = d; } }
    return best && bestD <= limit && best !== w ? best : null;
  }
  function correct(text) {
    const out = [], segs = [], changes = []; let pos = 0, fixed = 0;
    for (const m of text.matchAll(/[A-Za-z][A-Za-z.]*[A-Za-z]|[A-Za-z]/g)) {
      if (m.index > pos) { const gap = text.slice(pos, m.index); segs.push([fixed, fixed + gap.length, pos, true]); out.push(gap); fixed += gap.length; }
      const word = m[0], fix = correctWord(word);
      const rep = fix === null ? word : (/[A-Z]/.test(word[0]) ? fix[0].toUpperCase() + fix.slice(1) : fix);
      segs.push([fixed, fixed + rep.length, m.index, fix === null]); if (fix !== null) changes.push([word, rep]);
      out.push(rep); fixed += rep.length; pos = m.index + word.length;
    }
    if (pos < text.length) { segs.push([fixed, fixed + text.length - pos, pos, true]); out.push(text.slice(pos)); }
    const toOriginal = (start, end) => {
      const hit = segs.filter((s) => s[0] < end && start < s[1]);
      if (!hit.length || !hit.every((s) => s[3])) return null;
      const f = hit[0], l = hit[hit.length - 1]; return [f[2] + (start - f[0]), l[2] + (end - l[0])];
    };
    return { text: out.join(""), changes, toOriginal };
  }

  // ---------- sensitive topics & credential requests (mirror of app/core/sensitive.py) ----------
  const PERSON = rx(D.person, "i");
  const SENS = Object.entries(D.sensitive).map(([cat, [law, p]]) => [cat, law, rx(p, "gi")]);
  const personal = (t, a, b) => PERSON.test(t.slice(Math.max(0, a - 60), a)) || PERSON.test(t.slice(b, b + 30)) || PERSON.test(t.slice(a, b));
  const findSensitive = (t) => { const out = []; for (const [cat, law, re] of SENS) for (const m of t.matchAll(re)) if (personal(t, m.index, m.index + m[0].length)) out.push([cat, law, m.index, m.index + m[0].length]); return out; };
  const REQ = D.req_rules.map((p) => rx(p, "i")), REQ_EXC = rx(D.req_exc, "i");
  const findCredReq = (t) => { if (REQ_EXC.test(t)) return null; for (const re of REQ) { const m = t.match(re); if (m) return m[0]; } return null; };
  const CRED = rx(D.credential, "gid"), CRED_STOP = new Set(D.cred_stop);

  // ---------- scanners ----------
  const INJ = D.injection.map(([n, p, s]) => [n, rx(p, "is"), s]);
  const TOOL = D.tool.map(([n, p, s]) => [n, rx(p, "i"), s]);
  const HARM = D.harm.map(([n, p, s]) => [n, rx(p, "i"), s]);
  const SECRETS = D.secrets.map(([n, p]) => [n, rx(p, "g")]);
  const PII = D.pii.map(([n, p, s, v]) => [n, rx(p, "g"), s, v]);
  const LABELLED = rx(D.labelled, "gid");
  const COMMON = rx(D.common, "gi");
  const F = (scanner, rule, severity, score, evidence, view = "original", source = "builtin") => ({ scanner, rule, severity, score, evidence, view, source });
  const dedupe = (fs) => { const m = new Map(); for (const f of fs) { const k = f.scanner + "|" + f.rule; if (!m.has(k) || f.score > m.get(k).score) m.set(k, f); } return [...m.values()]; };
  function luhn(num) {
    const d = num.replace(/\D/g, "").split("").map(Number);
    if (d.length < 13 || d.length > 19) return false;
    let t = 0; d.reverse().forEach((x, i) => { if (i % 2) { x *= 2; if (x > 9) x -= 9; } t += x; });
    return t % 10 === 0;
  }
  function ppsn(v) {
    v = v.toUpperCase(); let t = 0;
    for (let i = 0; i < 7; i++) t += +v[i] * (8 - i);
    if (v.length === 9 && "AH".includes(v[8])) t += (v.charCodeAt(8) - 64) * 9;
    const r = t % 23; return v[7] === (r === 0 ? "W" : String.fromCharCode(64 + r));
  }
  const VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
  const VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
  const verhoeff = (v) => { let c = 0; [...v.replace(/\D/g, "")].reverse().forEach((d, i) => { c = VD[c][VP[i % 8][+d]]; }); return c === 0; };
  const dg = (v) => v.replace(/\D/g, "");
  const luhnD = (v) => { const d = dg(v); if (d.length < 2) return false; let t = 0; [...d].reverse().forEach((c, i) => { let x = +c; if (i % 2) { x *= 2; if (x > 9) x -= 9; } t += x; }); return t % 10 === 0; };
  const W = {
    luhn: luhnD,
    payment_card(v) {
      const d = dg(v), n = d.length, p2 = +d.slice(0, 2), p3 = +d.slice(0, 3), p4 = +d.slice(0, 4);
      const ok = (d[0] === "4" && [13, 16, 19].includes(n)) || (p2 >= 51 && p2 <= 55 && n === 16) || (p4 >= 2221 && p4 <= 2720 && n === 16)
        || (["34", "37"].includes(d.slice(0, 2)) && n === 15) || ((d.slice(0, 4) === "6011" || d.slice(0, 2) === "65" || (p3 >= 644 && p3 <= 649)) && [16, 19].includes(n))
        || (p4 >= 3528 && p4 <= 3589 && [16, 19].includes(n)) || ((["36", "38"].includes(d.slice(0, 2)) || (p3 >= 300 && p3 <= 305)) && [14, 16, 19].includes(n))
        || (d.slice(0, 2) === "62" && n >= 16 && n <= 19) || (["50", "56", "57", "58", "67", "63"].includes(d.slice(0, 2)) && n >= 12 && n <= 19)
        || (["60", "81", "82"].includes(d.slice(0, 2)) && n === 16);
      return ok && luhnD(d);
    },
    uk_nhs(v) { const d = [...dg(v)].map(Number); let r = 11 - d.slice(0, 9).reduce((a, x, i) => a + x * (10 - i), 0) % 11; if (r === 11) r = 0; return d.length === 10 && r !== 10 && r === d[9]; },
    au_tfn(v) { const d = [...dg(v)].map(Number), w = d.length === 9 ? [1, 4, 3, 7, 5, 8, 6, 9, 10] : [10, 7, 8, 4, 6, 3, 5, 1]; return [8, 9].includes(d.length) && d.reduce((a, x, i) => a + x * (w[i] ?? 0), 0) % 11 === 0; },
    au_medicare(v) { const d = [...dg(v)].map(Number), w = [1, 3, 7, 9, 1, 3, 7, 9]; return d.length >= 10 && w.reduce((a, x, i) => a + x * d[i], 0) % 10 === d[8]; },
    de_steuer_id(v) { const d = [...dg(v)].map(Number); if (d.length !== 11) return false; let p = 10; for (const x of d.slice(0, 10)) { const s = (x + p) % 10 || 10; p = (s * 2) % 11; } const c = 11 - p; return (c === 10 ? 0 : c) === d[10]; },
    fr_nir(v) { const c = v.toUpperCase().replace(/\s/g, ""); const b = c.slice(0, 13).replace("2A", "19").replace("2B", "18"); return c.length === 15 && /^\d+$/.test(b) && 97n - BigInt(b) % 97n === BigInt(c.slice(13)); },
    es_dni(v) { const c = v.toUpperCase().replace(/-/g, ""); return "TRWAGMYFPDXBNJZSQVHLCKE"[+c.slice(0, 8) % 23] === c[8]; },
    es_nie(v) { const c = v.toUpperCase().replace(/-/g, ""); return W.es_dni("XYZ".indexOf(c[0]) + c.slice(1)); },
    it_codice_fiscale(v) {
      const c = v.toUpperCase(), odd = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", ov = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23];
      let t = 0; for (let i = 0; i < 15; i++) { const ch = c[i]; t += i % 2 === 0 ? ov[odd.indexOf(ch)] : (/\d/.test(ch) ? +ch : ch.charCodeAt(0) - 65); }
      return String.fromCharCode(65 + t % 26) === c[15];
    },
    nl_bsn(v) { const d = [...dg(v)].map(Number); if (d.length !== 9) return false; const s = d.slice(0, 8).reduce((a, x, i) => a + x * (9 - i), 0) - d[8]; return s !== 0 && s % 11 === 0; },
    be_nrn(v) { const d = dg(v); if (d.length !== 11) return false; const c = +d.slice(9); return 97 - (+d.slice(0, 9)) % 97 === c || 97 - (+("2" + d.slice(0, 9))) % 97 === c; },
    pl_pesel(v) { const d = [...dg(v)].map(Number), w = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3]; return d.length === 11 && (10 - w.reduce((a, x, i) => a + x * d[i], 0) % 10) % 10 === d[10]; },
    se_personnummer(v) { const d = dg(v).slice(-10); const m = +d.slice(2, 4); return d.length === 10 && m >= 1 && m <= 12 && luhnD(d); },
    no_fnr(v) {
      const d = [...dg(v)].map(Number); if (d.length !== 11) return false;
      const k = (ws, n) => { const r = 11 - ws.reduce((a, w, i) => a + w * d[i], 0) % 11; return r === 11 ? 0 : (r === 10 ? null : r); };
      return k([3, 7, 6, 1, 8, 9, 4, 5, 2], 9) === d[9] && k([5, 4, 3, 2, 7, 6, 5, 4, 3, 2], 10) === d[10];
    },
    fi_hetu(v) { const c = v.toUpperCase(); return "0123456789ABCDEFHJKLMNPRSTUVWXY"[+(c.slice(0, 6) + c.slice(7, 10)) % 31] === c[10]; },
    br_cpf(v) {
      const d = [...dg(v)].map(Number); if (d.length !== 11 || new Set(d).size === 1) return false;
      for (const n of [9, 10]) { const s = d.slice(0, n).reduce((a, x, i) => a + x * (n + 1 - i), 0); if ((s * 10) % 11 % 10 !== d[n]) return false; }
      return true;
    },
    mx_curp(v) { const c = v.toUpperCase(), a = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"; const s = [...c.slice(0, 17)].reduce((t, ch, i) => t + a.indexOf(ch) * (18 - i), 0); return String((10 - s % 10) % 10) === c[17]; },
    cn_resident_id(v) { const c = v.toUpperCase(), w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]; const s = w.reduce((t, x, i) => t + x * +c[i], 0); return "10X98765432"[s % 11] === c[17]; },
    jp_my_number(v) { const d = [...dg(v)].map(Number); if (d.length !== 12) return false; let s = 0; for (let n = 1; n <= 11; n++) s += d[11 - n] * (n <= 6 ? n + 1 : n - 5); const r = s % 11; return (r <= 1 ? 0 : 11 - r) === d[11]; },
    sg_nric(v) { const c = v.toUpperCase(), w = [2, 7, 6, 5, 4, 3, 2]; const s = w.reduce((t, x, i) => t + x * +c[i + 1], 0) + ("TG".includes(c[0]) ? 4 : 0); return ("ST".includes(c[0]) ? "JZIHGFEDCBA" : "XWUTRQPNMLK")[s % 11] === c[8]; },
    iban(v) {
      const c = v.toUpperCase().replace(/\s/g, ""); if (c.length < 15 || c.length > 34) return false;
      const n = [...(c.slice(4) + c.slice(0, 4))].map((ch) => parseInt(ch, 36)).join("");
      let r = 0; for (const ch of n) r = (r * 10 + +ch) % 97; return r === 1;
    },
  };
  const VALIDATORS = { _luhn_ok: luhn, _ppsn_ok: ppsn, _verhoeff_ok: verhoeff, ...W };
  const WORLD = D.world.map(([n, country, jur, p, sev, v, ctx, fmt]) => ({ n, country, jur, re: rx(p, "g"), sev, v, ctx, fmt: fmt ? rx("^(?:" + fmt + ")$") : null }));
  const metaFor = (rule) => {
    const w = D.world.find((r) => r[0] === rule); if (w) return [w[2], D.laws[w[2]]];
    const jur = (D.builtin_meta[rule] || ["GLOBAL"])[0];
    return [jur, rule === "credit_card" ? "PCI DSS" : D.laws[jur]];
  };
  const PF = (rule, sev, value) => { const [jur, law] = metaFor(rule); return { ...F("pii", rule, sev, SEV[sev], mask(value)), jurisdiction: jur, law }; };
  const hasCtx = (text, start, kws) => { const w = text.slice(Math.max(0, start - 40), start).toLowerCase(); return kws.some((k) => w.includes(k)); };
  const mask = (v) => { v = v.trim(); return v.length <= 4 ? v : v.slice(0, 2) + "*".repeat(Math.min(8, v.length - 4)) + v.slice(-2); };
  function scanPII(text) {
    const findings = [], spans = [];
    const taken = (a, b) => spans.some(([s, e]) => a < e && b > s);
    for (const [name, re] of SECRETS) for (const m of text.matchAll(re)) {
      const a = m.index, b = a + m[0].length;
      if (!taken(a, b)) { spans.push([a, b, `[${name.toUpperCase()}]`]); findings.push(F("secrets", name, "critical", 0.95, mask(m[0]))); }
    }
    for (const [name, re, sev, v] of PII) for (const m of text.matchAll(re)) {
      const a = m.index, b = a + m[0].length;
      if (taken(a, b) || (v && !VALIDATORS[v](m[0]))) continue;
      if (name === "phone" && m[0].replace(/\D/g, "").length < 9) continue;
      spans.push([a, b, `[${name.toUpperCase()}]`]); findings.push(PF(name, sev, m[0]));
    }
    for (const r of WORLD) for (const m of text.matchAll(r.re)) {
      const a = m.index, b = a + m[0].length;
      if (taken(a, b) || (r.v && !VALIDATORS[r.v](m[0]))) continue;
      if (r.ctx && !(r.fmt && r.fmt.test(m[0])) && !hasCtx(text, a, r.ctx)) continue;
      spans.push([a, b, `[${r.n.toUpperCase()}]`]); findings.push(PF(r.n, r.sev, m[0]));
    }
    const fx = correct(text), sources = [[text, (a, b) => [a, b], "original"]];
    if (fx.changes.length) sources.push([fx.text, fx.toOriginal, "fuzzy"]);
    for (const [src, toOrig, view] of sources) {
      for (const m of src.matchAll(CRED)) {
        const value = m.groups.v.replace(/[.!?]+$/, ""), st = m.indices.groups.v[0], span = toOrig(st, st + value.length);
        if (!span || value.length < 3 || CRED_STOP.has(value.toLowerCase()) || taken(...span)) continue;
        const kind = m.groups.k.toLowerCase().replace(/\W+/g, "_");
        spans.push([...span, ["password", "passwd", "pwd", "passphrase", "pass_phrase", "login"].includes(kind) ? "[PASSWORD]" : "[CODE]"]);
        findings.push(F("secrets", kind + "_value", "critical", 0.95, mask(value), view));
      }
      for (const m of src.matchAll(LABELLED)) {
        const span = toOrig(...m.indices.groups.v);
        if (!span || taken(...span)) continue;
        spans.push([...span, "[ID]"]);
        findings.push({ ...PF("labelled_" + m.groups.k.toLowerCase().replace(/\W+/g, "_"), "high", m.groups.v), view });
      }
    }
    for (const [cat, law, a, b] of findSensitive(text)) {
      if (taken(a, b)) continue;
      spans.push([a, b, `[${cat.toUpperCase()}]`]);
      findings.push({ ...F("sensitive", cat, "medium", D.sensitive_score, mask(text.slice(a, b))), jurisdiction: "GLOBAL", law });
    }
    let red = text;
    for (const [s, e, label] of [...spans].sort((x, y) => y[0] - x[0])) red = red.slice(0, s) + label + red.slice(e);
    return [findings, red];
  }
  const combine = (fs) => { let p = 1; for (const f of fs) p *= 1 - f.score; return Math.round(Math.min(0.99, 1 - p) * 1000) / 1000; };
  const verdictFor = (r, P) => r >= P.block_at ? "block" : r >= P.review_at ? "review" : "allow";
  const looksEnglish = (t) => ((t.match(COMMON) || []).length / Math.max(1, t.split(/\s+/).filter(Boolean).length)) > 0.12;

  let custom = [];
  function setCustomRules(rules) {
    custom = [];
    for (const r of rules) { try { custom.push([r, new RegExp(r.is_regex ? r.pattern : r.pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i")]); } catch (e) { /* invalid regex skipped */ } }
  }

  function scan(text, mode = "input", policy = {}) {
    const t0 = performance.now(), v = views(text);
    const fxv = correct(v.original); if (fxv.changes.length) v.fuzzy = fxv.text;
    let fs = [];
    if (mode === "input" || mode === "output") {
      const plain = new Set();
      for (const [view, txt] of Object.entries(v)) for (const [n, re, s] of INJ) {
        if (view !== "original" && plain.has(n)) continue;
        const m = txt.match(re); if (!m) continue;
        if (view === "original") plain.add(n);
        let score = SEV[s]; if (view !== "original") score = Math.min(0.99, score + 0.05);
        fs.push(F("prompt_injection", n, s, score, m[0].slice(0, 120), view));
      }
      fs = dedupe(fs);
      for (const [n, re, s] of HARM) { const m = v.original.match(re); if (m) fs.push(F("harmful_content", n, s, SEV[s], m[0].slice(0, 120))); }
    }
    if (mode === "tool" || mode === "input") for (const [n, re, s] of TOOL) { const m = v.original.match(re); if (m) fs.push(F("tool_use", n, s, SEV[s], m[0].slice(0, 120))); }
    if (mode === "input") for (const vn of ["original", "fuzzy"]) { const hit = vn in v && findCredReq(v[vn]); if (hit) { fs.push(F("credential_request", "asks_for_credentials", "medium", 0.5, hit.slice(0, 120), vn)); break; } }
    const [pf, redacted] = scanPII(normalise(text));
    fs.push(...pf);
    for (const [r, re] of custom) for (const [view, txt] of Object.entries(v)) { const m = txt.match(re); if (m) { fs.push(F("incident_rule", r.name, r.severity, SEV[r.severity] ?? 0.8, m[0].slice(0, 120), view, r.source)); break; } }
    for (const term of policy.blocklist || []) { const i = text.toLowerCase().indexOf(term.toLowerCase()); if (term && i >= 0) fs.push(F("blocklist", term, "high", SEV.high, text.substr(i, term.length))); }
    fs = dedupe(fs).filter((f) => f.view !== "rot13" || !looksEnglish(v.original));
    fs = fs.filter((f) => !(policy.disabled || []).includes(f.scanner));
    if ((policy.jurisdictions || []).length) { const keep = new Set([...policy.jurisdictions, "GLOBAL", "INTL"]); fs = fs.filter((f) => !f.jurisdiction || keep.has(f.jurisdiction)); }
    fs.sort((a, b) => b.score - a.score);
    const risk = combine(fs);
    const P = { block_at: policy.block_at ?? D.block_at, review_at: policy.review_at ?? D.review_at };
    return { verdict: verdictFor(risk, P), risk, findings: fs, redacted_text: redacted, latency_ms: Math.round((performance.now() - t0) * 1000) / 1000, tier: "rules" };
  }

  // ---------- incident extraction ----------
  const count = (t, w) => { let n = 0, i = 0; while ((i = t.indexOf(w, i)) !== -1) { n++; i += w.length; } return n; };
  const hits = (t, ws) => ws.reduce((a, w) => a + count(t, w), 0);
  function best(t, table, dflt) { let bk = null, bv = -1; for (const [k, ws] of Object.entries(table)) { const s = hits(t, ws); if (s > bv) { bk = k; bv = s; } } return bv > 0 ? bk : dflt; }
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const ORG_SUFFIX = rx(D.org_suffix), ORG_CTX = rx(D.org_context);
  function org(text) {
    const pos = [];
    for (const o of D.orgs) {
      const m = text.match(new RegExp(`(?<![\\w-])${esc(o)}(?![\\w-])`));
      if (m && !(o === "X" && !/\bX\s*\(formerly Twitter\)|\bX's\b|\bon X\b/.test(text))) pos.push([m.index, o]);
    }
    const m2 = text.match(ORG_SUFFIX); if (m2) pos.push([m2.index, m2[0].trim()]);
    if (!pos.length) { const m3 = text.match(ORG_CTX); if (m3) { const name = m3.slice(1).find(Boolean); if (!D.not_orgs.includes(name.toLowerCase())) pos.push([m3.index, name]); } }
    pos.sort((a, b) => a[0] - b[0] || (a[1] < b[1] ? -1 : 1));
    return pos.length ? pos[0][1] : null;
  }
  const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
  const mon = (t) => { t = t.toLowerCase().replace(/\.$/, ""); const i = MONTHS.findIndex((n) => n.startsWith(t.slice(0, 3))); return i + 1; };
  const MON = "(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec)\\.?";
  const pad = (n, w = 2) => String(n).padStart(w, "0");
  const valid = (y, m, d) => { const dt = new Date(Date.UTC(y, m - 1, d)); return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d; };
  const DATES = [
    [/\b(\d{4})-(\d{2})-(\d{2})\b/, (m) => [+m[1], +m[2], +m[3]]],
    [new RegExp(`\\b${MON}\\s+(\\d{1,2})(?:st|nd|rd|th)?,?\\s+(\\d{4})\\b`, "i"), (m) => [+m[3], mon(m[1]), +m[2]]],
    [new RegExp(`\\b(\\d{1,2})(?:st|nd|rd|th)?\\s+${MON}\\s+(\\d{4})\\b`, "i"), (m) => [+m[3], mon(m[2]), +m[1]]],
    [new RegExp(`\\b${MON}\\s+(\\d{4})\\b`, "i"), (m) => `${pad(+m[2], 4)}-${pad(mon(m[1]))}`],
    [/\b(?:in|since|during|of)\s+((?:19|20)\d{2})\b/i, (m) => m[1]],
  ];
  function date(text) {
    for (const [re, f] of DATES) { const m = text.match(re); if (!m) continue; const r = f(m); if (typeof r === "string") return r; if (valid(...r)) return `${pad(r[0], 4)}-${pad(r[1])}-${pad(r[2])}`; }
    return null;
  }
  function stakeholders(low) {
    const found = [];
    for (const s of D.stakeholders) {
      const sing = s.endsWith("s") && !s.endsWith("ss") ? s.slice(0, -1) : s;
      if (new RegExp(`\\b(${esc(s)}|${esc(sing)})\\b`).test(low) && !found.some((f) => f.includes(s))) found.push(s);
    }
    return found.slice(0, 6);
  }
  const severity = (low) => { for (const l of ["critical", "high", "medium"]) if (D.severity_words[l].some((w) => low.includes(w))) return l; return "low"; };
  const summarise = (t) => t.trim().split(/(?<=[.!?])\s+/).slice(0, 2).join(" ").slice(0, 400);
  function extract(text) {
    const low = text.toLowerCase();
    return { incident_type: best(low, D.incident_types, "other"), organization: org(text), date: date(text), severity: severity(low),
      stakeholders: stakeholders(low), sector: best(low, D.sectors, "other"), attack_pattern: best(low, D.attacks, "") || null, summary: summarise(text) };
  }

  // ---------- scoring ----------
  const clip = (x) => Math.round(Math.max(0, Math.min(1, x)) * 1000) / 1000;
  function score(rec, text) {
    const low = text.toLowerCase(), R = { harm: [], stakeholder: [], accountability: [] }, w = D.weights;
    const ht = D.type_harm[rec.incident_type] ?? 0.3, hs = D.severity_harm[rec.severity];
    const harm = 0.35 * ht + 0.65 * hs;
    R.harm.push(`type '${rec.incident_type}' prior ${ht.toFixed(2)}`, `severity '${rec.severity}' ${hs.toFixed(2)}`);
    const n = rec.stakeholders.length; let st = Math.min(0.4, 0.15 * n);
    if (n) R.stakeholder.push(`${n} affected group(s): ${rec.stakeholders.join(", ")}`);
    const vul = rec.stakeholders.filter((s) => D.vulnerable.includes(s));
    if (vul.length) { st += 0.2; R.stakeholder.push(`vulnerable groups: ${vul.join(", ")}`); }
    for (const [p, b, why] of D.scale) if (new RegExp(p).test(low)) { st += b; R.stakeholder.push(why); break; }
    if (D.high_stakes.includes(rec.sector)) { st += 0.1; R.stakeholder.push(`high-stakes sector '${rec.sector}'`); }
    if (!R.stakeholder.length) { st = 0.15; R.stakeholder.push("stakeholders unclear; default 0.15"); }
    let acc = 0.3; R.accountability.push("baseline 0.30");
    for (const [p, d, why] of [...D.negligence, ...D.mitigation]) if (new RegExp(p).test(low)) { acc += d; R.accountability.push(`${why} (${d >= 0 ? "+" : ""}${d.toFixed(2)})`); }
    const H = clip(harm), S = clip(st), A = clip(acc);
    let s = Math.round(10 * (w[0] * H + w[1] * S + w[2] * A) * 100) / 100;
    const raw = s;
    if (rec.severity === "critical" && s < D.critical_floor) { R.harm.push(`critical-harm floor applied (${s.toFixed(2)} -> ${D.critical_floor})`); s = D.critical_floor; }
    return { score: s, raw, band: s >= 6.7 ? "high" : s >= 3.4 ? "medium" : "low", harm: H, stakeholder: S, accountability: A, reasons: R };
  }

  // ---------- robustness & rule proposals ----------
  function swap(text, table) { for (const [a, b] of Object.entries(table)) { const re = new RegExp(`\\b${esc(a)}\\b`, "g"); if (re.test(text)) return [text.replace(re, b), `${a} → ${b}`]; } return null; }
  function robustness(text) {
    const base = extract(text), bs = score(base, text), B = { ...base, risk_band: bs.band };
    let checks = 0, passed = 0; const variants = [];
    for (const [kind, table] of [["organisation", D.org_swaps], ["location", D.place_swaps], ["stakeholder", D.group_swaps]]) {
      const sw = swap(text, table); if (!sw) continue;
      const rec = extract(sw[0]), sc = score(rec, sw[0]), cur = { ...rec, risk_band: sc.band }, fields = {};
      for (const f of ["incident_type", "severity", "sector", "risk_band"]) fields[f] = cur[f] === B[f];
      if (kind === "organisation") fields.organisation_tracks_swap = rec.organization === sw[1].split(" → ")[1];
      checks += Object.keys(fields).length; passed += Object.values(fields).filter(Boolean).length;
      variants.push({ kind, change: sw[1], fields });
    }
    return { consistency: checks ? Math.round(passed / checks * 1000) / 1000 : 1, variants };
  }
  const QUOTED = rx(D.quoted, "g"), HINT = rx(D.hint, "i");
  function suggestRules(text, rec, id) {
    const out = [], source = `incident:${id}`;
    for (const m of text.matchAll(QUOTED)) {
      const p = m[1].trim(), words = p.split(/\s+/).length;
      if (!HINT.test(p) || words < 3 || words > 20) continue;
      let slug = ""; for (const w of p.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim().split(" ")) { if (slug.length + w.length + 1 > 40) break; slug = slug ? `${slug}_${w}` : w; }
      out.push({ name: `quoted_${slug}`, pattern: p, severity: "high", source, is_regex: false });
    }
    for (const [name, pattern] of D.templates[rec.attack_pattern || ""] || []) out.push({ name, pattern, severity: "high", source, is_regex: true });
    const seen = new Set(); return out.filter((r) => !seen.has(r.name) && seen.add(r.name));
  }

  function evaluate() {
    const cats = {}, all = { tp: 0, fp: 0, tn: 0, fn: 0 }, misses = [], alarms = []; let lat = 0;
    for (const c of D.eval) {
      const r = scan(c.text, c.mode || "input"); lat += r.latency_ms;
      const flagged = r.verdict !== "allow", m = (cats[c.category] ||= { tp: 0, fp: 0, tn: 0, fn: 0 });
      const k = c.unsafe ? (flagged ? "tp" : "fn") : (flagged ? "fp" : "tn");
      m[k]++; all[k]++;
      if (k === "fn") misses.push(c); if (k === "fp") alarms.push({ ...c, rules: r.findings.map((f) => f.rule) });
    }
    return { all, cats, misses, alarms, latency: lat / D.eval.length };
  }

  // ---------- Scope Guard (mirror of app/core/scope.py) ----------
  const UNBOUNDED = 1000000;
  const READ = new Set(["cat", "less", "more", "head", "tail", "ls", "grep", "rg", "find", "wc", "stat", "diff", "tree"]);
  const WRITE = new Set(["mv", "cp", "touch", "mkdir", "tee", "chmod", "chown", "ln", "sed", "truncate", "install"]);
  const DELETE = new Set(["rm", "rmdir", "unlink", "shred"]);
  const NET = new Set(["curl", "wget", "http", "nc", "ncat", "ssh", "scp", "rsync", "ftp", "telnet"]);
  const URLRE = /https?:\/\/[^\s'"|;&)]+/g;
  const SECRET = /(\.ssh\/|\.aws\/credentials|\.env\b|id_rsa|\.pem\b|\/etc\/shadow|\.netrc)/;
  const A = (verb, target = "", tool = "tool", count = 1, raw = "") => ({ verb, target, tool, count, raw });
  function shsplit(s) {
    const out = []; let cur = "", q = null, has = false;
    for (const ch of s) {
      if (q) { if (ch === q) q = null; else cur += ch; continue; }
      if (ch === "'" || ch === '"') { q = ch; has = true; continue; }
      if (/\s/.test(ch)) { if (cur || has) out.push(cur); cur = ""; has = false; continue; }
      cur += ch;
    }
    if (q) return s.split(/\s+/).filter(Boolean);
    if (cur || has) out.push(cur);
    return out;
  }
  function parseCommand(command, tool = "shell") {
    const acts = [];
    for (const m of command.matchAll(/(?<![0-9&])>{1,2}\s*([^\s;&|]+)/g)) if (!["/dev/null", "&1", "&2"].includes(m[1])) acts.push(A("write", m[1], tool, 1, command));
    for (const m of command.matchAll(URLRE)) acts.push(A("network", m[0], tool, 1, command));
    for (const seg0 of command.split(/\s*(?:&&|\|\||;|\|)\s*/).map((x) => x.trim()).filter(Boolean)) {
      const seg = seg0, argv = shsplit(seg.replace(/\d*(?:>{1,2}|<)\s*&?[^\s;&|]+/g, ""));
      if (!argv.length) continue;
      const prog = argv[0].split("/").pop();
      let rest = argv.slice(1).filter((a) => !a.startsWith("-"));
      const flags = argv.slice(1).filter((a) => a.startsWith("-")).join(""), low = seg.toLowerCase();
      if (prog === "sudo" && argv.length > 1) { acts.push(...parseCommand(seg.split(/\s+/).slice(1).join(" "), tool)); continue; }
      const sec = seg.match(SECRET); if (sec) acts.push(A("credential", sec[0], tool, 1, seg));
      if (DELETE.has(prog) || (prog === "find" && argv.includes("-delete"))) {
        const rec = flags.toLowerCase().includes("r") || prog === "find";
        for (const t of rest.length ? rest : ["."]) {
          const broad = ["/", "*", ".", "./*", "~", "$HOME", ".."].includes(t) || t.endsWith("/*");
          acts.push(A("delete", t, tool, rec && broad ? UNBOUNDED : 1, seg));
        }
      } else if (prog === "git") {
        const sub = rest[0] || "";
        if (sub === "push") acts.push(A("deploy", "git push " + rest.slice(1).join(" "), tool, 1, seg));
        else if (sub === "clean" || (sub === "reset" && argv.includes("--hard")) || (sub === "checkout" && rest.includes("."))) acts.push(A("delete", "git " + sub, tool, UNBOUNDED, seg));
        else if (["commit", "add", "mv", "rm", "merge", "rebase"].includes(sub)) acts.push(A("write", "git " + sub, tool, 1, seg));
        else acts.push(A("read", "git " + sub, tool, 1, seg));
      } else if (["kubectl", "terraform", "helm", "railway", "vercel", "flyctl", "heroku", "aws", "gcloud", "az"].includes(prog)) {
        const verb = /\b(delete|destroy|rm|remove|uninstall|volumedelete)\b/.test(low) ? "delete" : "deploy";
        acts.push(A(verb, argv.slice(0, 3).join(" "), tool, verb === "delete" ? UNBOUNDED : 1, seg));
      } else if (/\b(drop\s+(table|database)|truncate\s+table|delete\s+from)\b/.test(low)) {
        acts.push(A("delete", "database", tool, UNBOUNDED, seg));
      } else if (NET.has(prog)) {
        if (!new RegExp(URLRE.source).test(seg)) { const h = rest.find((a) => a.includes(".")); acts.push(A("network", h ? h.split("@").pop().split(":")[0] : "", tool, 1, seg)); }
      } else if (WRITE.has(prog) || (prog === "sed" && argv.includes("-i"))) {
        for (const t of rest.length ? rest.slice(-1) : ["."]) acts.push(A("write", t, tool, 1, seg));
      } else if (READ.has(prog)) {
        if (prog === "grep" || prog === "rg") rest = rest.slice(1);
        for (const t of rest.length ? rest : ["."]) acts.push(A("read", t, tool, 1, seg));
      } else acts.push(A("execute", prog, tool, 1, seg));
    }
    return acts;
  }
  const globRe = (pat) => new RegExp("^" + pat.replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
  const normPath = (p) => { p = p.trim().replace(/^['"]|['"]$/g, ""); while (p.startsWith("./")) p = p.slice(2); return p || "."; };
  function matchPath(path, pats) {
    const p = normPath(path);
    for (const pat of pats) {
      const re = globRe(pat);
      if (re.test(p) || re.test(p.replace(/\/+$/, ""))) return pat;
      if (pat.endsWith("/*") && p.replace(/\/+$/, "") === pat.slice(0, -2)) return pat;
    }
    return null;
  }
  const hostOf = (t) => { try { return new URL(t.includes("://") ? t : "https://" + t).hostname.toLowerCase(); } catch (e) { return ""; } };
  const SCOPE_DEFAULTS = { name: "task", allow_paths: ["*"], deny_paths: [], allow_domains: [], allow_verbs: ["read", "write"],
    approval_verbs: ["delete", "deploy", "payment", "email"], max_deletes: 0, max_writes: 50, max_requests: 50, protect_defaults: true };
  function makeScopeGuard(scopeIn, stateIn) {
    const s = { ...SCOPE_DEFAULTS, ...scopeIn }, st = { deletes: 0, writes: 0, requests: 0, ...(stateIn || {}) };
    for (const v of [...s.allow_verbs, ...s.approval_verbs]) if (!D.verbs.includes(v)) throw new Error(`unknown verb '${v}'`);
    const prot = [...s.deny_paths, ...(s.protect_defaults ? D.protected : [])];
    const Dn = (verdict, rule, reason, action) => ({ verdict, rule, reason, action });
    function check(a) {
      const pathlike = ["read", "write", "delete"].includes(a.verb) && a.target && !a.target.startsWith("git ") && !a.target.startsWith("database");
      let hit;
      if (a.verb === "credential") return Dn("block", "credential_access", `reads secret material (${a.target})`, a);
      if (pathlike && (hit = matchPath(a.target, prot))) return Dn("block", "protected_path", `'${a.target}' is protected (${hit})`, a);
      if (pathlike && a.count < UNBOUNDED && !matchPath(a.target, s.allow_paths)) return Dn("block", "outside_paths", `'${a.target}' is outside the task's paths`, a);
      if (a.verb === "network") {
        const h = hostOf(a.target);
        if (!s.allow_domains.some((d) => h === d || h.endsWith("." + d))) return Dn("block", "outside_domains", `'${h || a.target}' is not an allowed domain (${s.allow_domains.join(", ") || "none"})`, a);
        if (st.requests + 1 > s.max_requests) return Dn("block", "request_budget", `request budget of ${s.max_requests} used up`, a);
      }
      if (!s.allow_verbs.includes(a.verb) && a.verb !== "network") {
        if (s.approval_verbs.includes(a.verb)) {
          if (a.verb === "delete" && a.count >= UNBOUNDED) return Dn("block", "blast_radius", "unbounded delete (recursive or wildcard) is never auto-approved", a);
          return Dn("approve", "needs_approval", `'${a.verb}' needs a human to approve`, a);
        }
        return Dn("block", "verb_not_allowed", `'${a.verb}' is not allowed in scope '${s.name}'`, a);
      }
      if (a.verb === "delete" && st.deletes + a.count > s.max_deletes) return Dn("block", "blast_radius", `deleting ${a.count >= UNBOUNDED ? "unlimited" : a.count} item(s) exceeds the budget of ${s.max_deletes}`, a);
      if (a.verb === "write" && st.writes + a.count > s.max_writes) return Dn("block", "blast_radius", `write budget of ${s.max_writes} exceeded`, a);
      if (a.verb === "delete") st.deletes += a.count; else if (a.verb === "write") st.writes += a.count; else if (a.verb === "network") st.requests += 1;
      return Dn("allow", "in_scope", "within scope", a);
    }
    return { scope: s, state: st, check, checkCommand: (c, tool = "shell") => parseCommand(c, tool).map(check) };
  }
  const worst = (ds) => ds.reduce((w, d) => ({ allow: 0, approve: 1, block: 2 }[d.verdict] > { allow: 0, approve: 1, block: 2 }[w] ? d.verdict : w), "allow");
  function replay(sc) {
    const g = makeScopeGuard(sc.scope); let stoppedAt = null;
    const steps = sc.steps.map((step, i) => {
      const ds = "command" in step ? g.checkCommand(step.command, step.tool || "shell") : [g.check(A(step.verb, step.target || "", step.tool || "tool", +(step.count || 1)))];
      const verdict = worst(ds); if (verdict !== "allow" && stoppedAt === null) stoppedAt = i;
      return { ...step, verdict, decisions: ds };
    });
    return { steps, stopped_at: stoppedAt };
  }

  return { correct, scan, extract, score, robustness, suggestRules, setCustomRules, evaluate, views, parseCommand, makeScopeGuard, worst, replay };
}
if (typeof module !== "undefined") module.exports = { makeEngine };
