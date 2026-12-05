const { makeEngine } = require("./engine.js");
const D = require("./data.json"), R = require("./ref.json");
const E = makeEngine(D);
let bad = 0;
for (const r of R.scan) {
  const j = E.scan(r.text, r.mode), rules = j.findings.map(f => f.rule).sort();
  const views = j.findings.map(f => f.rule + "@" + f.view).sort();
  if (JSON.stringify(views) !== JSON.stringify(r.views)) { bad++; console.log("VIEW MISMATCH", r.text.slice(0, 50), r.views, views); }
  if (j.verdict !== r.verdict || Math.abs(j.risk - r.risk) > 0.002 || JSON.stringify(rules) !== JSON.stringify(r.rules) || j.redacted_text !== r.redacted) {
    bad++; console.log("SCAN MISMATCH", r.text.slice(0, 60), { py: [r.verdict, r.risk, r.rules, r.redacted], js: [j.verdict, j.risk, rules, j.redacted_text] });
  }
}
D.samples.forEach((s, i) => {
  const rec = E.extract(s.text), sc = E.score(rec, s.text), p = R.inc[i];
  for (const k of ["incident_type", "organization", "date", "severity", "sector", "attack_pattern", "summary"])
    if (rec[k] !== p[k]) { bad++; console.log("EXTRACT", i, k, p[k], "vs", rec[k]); }
  if (JSON.stringify(rec.stakeholders) !== JSON.stringify(p.stakeholders)) { bad++; console.log("STAKE", i, p.stakeholders, rec.stakeholders); }
  if (Math.abs(sc.score - p.score) > 0.011 || sc.band !== p.band) { bad++; console.log("SCORE", i, p.score, sc.score); }
  if (E.robustness(s.text).consistency !== R.rob[i]) { bad++; console.log("ROB", i); }
});
const rules = E.suggestRules(R.rules_text, E.extract(R.rules_text), 11).map(r => [r.name, r.pattern, r.is_regex]);
if (JSON.stringify(rules) !== JSON.stringify(R.rules)) { bad++; console.log("RULES", rules, R.rules); }
for (const r of R.scan) {
  const j = E.scan(r.text, r.mode).findings.filter(f => f.scanner === "pii").map(f => `${f.rule}:${f.jurisdiction}:${f.law}`).sort();
  if (JSON.stringify(j) !== JSON.stringify(r.jur)) { bad++; console.log("JUR MISMATCH", r.text.slice(0, 50), r.jur, j); }
}
D.replays.forEach((sc, i) => {
  const js = E.replay(sc), py = R.replays[i];
  if (js.stopped_at !== py.stopped_at) { bad++; console.log("REPLAY STOP", sc.id, py.stopped_at, js.stopped_at); }
  js.steps.forEach((st, k) => {
    const a = st.decisions.map(d => d.verdict + ":" + d.rule).join(","), b = py.steps[k].decisions.map(d => d.verdict + ":" + d.rule).join(",");
    if (a !== b) { bad++; console.log("REPLAY STEP", sc.id, k, b, "vs", a); }
  });
});
for (const [cmd, exp] of R.scope_cmds) {
  const got = E.makeScopeGuard(R.scope_scope).checkCommand(cmd).map(d => [d.verdict, d.rule, d.action.verb, d.action.target]);
  if (JSON.stringify(got) !== JSON.stringify(exp)) { bad++; console.log("SCOPE CMD", cmd, JSON.stringify(exp), JSON.stringify(got)); }
}
const ev = E.evaluate(); console.log("eval", ev.all, "latency", ev.latency.toFixed(3));
console.log(bad ? `${bad} mismatches` : `PARITY OK: ${R.scan.length} scans (incl. jurisdiction/law), ${D.samples.length} incidents, rule proposals, ${D.replays.length} replays, ${R.scope_cmds.length} scope commands`);
