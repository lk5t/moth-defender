'use strict';
// Moth rule engine: a compact YARA-style pattern language expressed in JSON.
// Rule: { name, severity, category, targets?: ["pe","script","office","lnk","pdf","data"],
//         maxSize?: bytes, nameRegex?: "regex matched against the file name",
//         strings: { id: { text|hex|regex, nocase?, wide? } }, condition }
// Rules never use the "any" target: every rule must say which file kinds it applies to,
// which keeps documentation, YARA files and threat reports from matching.
// Condition: "a" | { all: [...] } | { any: [...] } | { atLeast: n, of: [...] } | { not: cond }

function hexToBuf(hex) {
  return Buffer.from(hex.replace(/[^0-9a-fA-F]/g, ''), 'hex');
}

function compile(rules) {
  const compiled = [];
  for (const r of rules) {
    try {
      const strings = {};
      for (const [id, s] of Object.entries(r.strings || {})) {
        const c = { id };
        if (s.regex) {
          c.re = new RegExp(s.regex, s.nocase ? 'i' : '');
        } else if (s.hex) {
          c.bytes = hexToBuf(s.hex);
        } else if (typeof s.text === 'string') {
          c.text = s.nocase ? s.text.toLowerCase() : s.text;
          c.nocase = !!s.nocase;
          if (s.wide) c.wide = Buffer.from(s.text, 'utf16le');
        }
        strings[id] = c;
      }
      compiled.push({ ...r, strings, targets: r.targets || ['pe'], nameRe: r.nameRegex ? new RegExp(r.nameRegex, 'i') : null });
    } catch (err) {
      // skip malformed rules rather than breaking the engine
    }
  }
  return compiled;
}

function evalCond(cond, hits) {
  if (typeof cond === 'string') return hits.has(cond);
  if (cond.all) return cond.all.every((c) => evalCond(c, hits));
  if (cond.any) return cond.any.some((c) => evalCond(c, hits));
  if (cond.atLeast) return cond.of.filter((c) => evalCond(c, hits)).length >= cond.atLeast;
  if (cond.not) return !evalCond(cond.not, hits);
  return false;
}

// ctx: { buf, latin1, lower, kind, name?, size? }
function match(compiledRules, ctx) {
  const results = [];
  for (const rule of compiledRules) {
    if (!rule.targets.includes(ctx.kind)) continue;
    if (rule.maxSize && ctx.size > rule.maxSize) continue;
    if (rule.nameRe && !rule.nameRe.test(ctx.name || '')) continue;
    const hits = new Set();
    for (const s of Object.values(rule.strings)) {
      let found = false;
      if (s.re) found = s.re.test(ctx.latin1);
      else if (s.bytes) found = ctx.buf.indexOf(s.bytes) !== -1;
      else if (s.text !== undefined) {
        found = s.nocase ? ctx.lower.includes(s.text) : ctx.latin1.includes(s.text);
        if (!found && s.wide) found = ctx.buf.indexOf(s.wide) !== -1;
      }
      if (found) hits.add(s.id);
    }
    if (hits.size && evalCond(rule.condition, hits)) {
      results.push({ name: rule.name, severity: rule.severity || 'high', category: rule.category || 'malware', description: rule.description || '', matched: [...hits] });
    }
  }
  return results;
}

module.exports = { compile, match };
