/*
 * AgentGuard rule engine — browser port.
 *
 * This file mirrors src/agentguard/engine.py line for line in behaviour and loads the
 * same rule document (rules.js, generated from src/agentguard/data/rules.json). The
 * landing page runs docs/parity.json against it on load, so any drift between the Python
 * CLI and this demo shows up as a failing self-test instead of a silent lie.
 */
(function (global) {
  "use strict";

  var SEV = { low: 1, medium: 2, high: 3, critical: 4 };
  var ACT = { allow: 0, warn: 1, block: 2 };
  var SENSITIVE = ["secret", "pii"];
  var MAX_FINDINGS = 50;

  var PLACEHOLDER_TOKENS = [
    "your_", "your-", "yourkey", "example", "sample", "dummy", "changeme", "change_me",
    "placeholder", "redacted", "xxxx", "****", "abc123", "<", ">", "${", "{{",
    "process.env", "os.environ", "getenv", "todo", "none", "null", "undefined", "false", "true"
  ];

  // ---------------------------------------------------------------- helpers
  function shannonEntropy(value) {
    if (!value) return 0;
    var counts = Object.create(null);
    for (var i = 0; i < value.length; i++) {
      var ch = value[i];
      counts[ch] = (counts[ch] || 0) + 1;
    }
    var total = value.length;
    var entropy = 0;
    for (var key in counts) {
      var p = counts[key] / total;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function maskValue(value, mode) {
    if (mode === "none") return value;
    if (mode === "full") return "*".repeat(Math.min(value.length, 24));
    if (value.length <= 8) return "*".repeat(value.length);
    var keep = value.length < 24 ? 4 : 6;
    return value.slice(0, keep) + "\u2026" + value.slice(-4);
  }

  function shorten(value, limit) {
    var flat = value.replace(/\s+/g, " ").trim();
    return flat.length <= limit ? flat : flat.slice(0, limit - 1) + "\u2026";
  }

  // ------------------------------------------------------------ validators
  function always() { return true; }

  function luhn(value) {
    var digits = value.replace(/[^0-9]/g, "");
    if (digits.length < 13 || digits.length > 19) return false;
    var sum = 0;
    for (var i = 0; i < digits.length; i++) {
      var digit = parseInt(digits[digits.length - 1 - i], 10);
      if (i % 2 === 1) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
    }
    return sum % 10 === 0;
  }

  function krRrn(value) {
    var digits = value.replace(/[^0-9]/g, "");
    if (digits.length !== 13) return false;
    var month = parseInt(digits.slice(2, 4), 10);
    var day = parseInt(digits.slice(4, 6), 10);
    if (month < 1 || month > 12 || day < 1 || day > 31) return false;
    if ("12345678".indexOf(digits[6]) === -1) return false;
    var weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
    var total = 0;
    for (var i = 0; i < 12; i++) total += parseInt(digits[i], 10) * weights[i];
    var check = (11 - (total % 11)) % 10;
    if (check === parseInt(digits[12], 10)) return true;
    return value.indexOf("-") !== -1 || value.indexOf(" ") !== -1;
  }

  function iban(value) {
    var compact = value.replace(/\s+/g, "").toUpperCase();
    if (compact.length < 15 || compact.length > 34) return false;
    var rearranged = compact.slice(4) + compact.slice(0, 4);
    var digits = "";
    for (var i = 0; i < rearranged.length; i++) {
      var ch = rearranged[i];
      if (ch >= "0" && ch <= "9") digits += ch;
      else if (ch >= "A" && ch <= "Z") digits += String(ch.charCodeAt(0) - 55);
      else return false;
    }
    var remainder = 0;
    for (var j = 0; j < digits.length; j++) {
      remainder = (remainder * 10 + parseInt(digits[j], 10)) % 97;
    }
    return remainder === 1;
  }

  function notPlaceholder(value) {
    var lowered = value.toLowerCase();
    for (var i = 0; i < PLACEHOLDER_TOKENS.length; i++) {
      if (lowered.indexOf(PLACEHOLDER_TOKENS[i]) !== -1) return false;
    }
    return true;
  }

  var VALIDATORS = {
    none: always,
    luhn: luhn,
    kr_rrn: krRrn,
    iban: iban,
    not_placeholder: notPlaceholder
  };

  // -------------------------------------------------------- context parsing
  function maskSqlLiterals(sql) {
    var chars = sql.split("");
    var i = 0;
    var n = sql.length;
    while (i < n) {
      var ch = sql[i];
      if (ch === "'" || ch === '"' || ch === "`") {
        var quote = ch;
        i++;
        while (i < n) {
          if (sql[i] === quote) break;
          chars[i] = " ";
          i++;
        }
        i++;
        continue;
      }
      if (ch === "-" && sql.slice(i, i + 2) === "--") {
        while (i < n && sql[i] !== "\n") { chars[i] = " "; i++; }
        continue;
      }
      if (ch === "/" && sql.slice(i, i + 2) === "/*") {
        while (i < n && sql.slice(i, i + 2) !== "*/") { chars[i] = " "; i++; }
        i += 2;
        continue;
      }
      i++;
    }
    return chars.join("");
  }

  function splitStatements(sql) {
    var out = [];
    var buffer = [];
    var start = 0;
    var inSingle = false;
    var inDouble = false;
    for (var i = 0; i < sql.length; i++) {
      var ch = sql[i];
      if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === '"' && !inSingle) inDouble = !inDouble;
      if (ch === ";" && !inSingle && !inDouble) {
        out.push([start, buffer.join("")]);
        buffer = [];
        start = i + 1;
      } else {
        buffer.push(ch);
      }
    }
    if (buffer.length && buffer.join("").trim()) out.push([start, buffer.join("")]);
    return out.filter(function (pair) { return pair[1].trim(); });
  }

  var SQL_START = ["select", "insert", "update", "delete", "drop", "truncate", "alter", "create",
    "grant", "revoke", "with", "merge", "copy", "flushall", "flushdb"];
  var COMMAND_START = ["rm", "sudo", "git", "curl", "wget", "docker", "podman", "kubectl", "helm",
    "terraform", "aws", "gcloud", "az", "npm", "npx", "pnpm", "yarn", "pip", "pip3", "python",
    "python3", "node", "bash", "sh", "zsh", "chmod", "chown", "mv", "cp", "dd", "mkfs", "nc",
    "ncat", "ssh", "scp", "rsync", "cat", "printenv", "env", "psql", "mysql", "mongo", "redis-cli",
    "systemctl", "pkill", "crontab", "find", "xargs", "make", "go", "cargo", "mvn"];

  function detectContext(value) {
    var stripped = (value || "").trim();
    if (!stripped) return "text";
    var lowered = stripped.toLowerCase();
    var firstWord = lowered.split(/\s+/)[0].replace(/^[(;]+/, "");
    if (SQL_START.indexOf(firstWord) !== -1 && lowered.indexOf(" ") !== -1) return "sql";
    if (COMMAND_START.indexOf(firstWord) !== -1) return "command";
    if (/;|&&|\|\||\||> \/dev/.test(lowered)) return "command";
    return "text";
  }

  // ------------------------------------------------------------- compiling
  function compileFlags(flags) {
    var allowed = "";
    (flags || "").split("").forEach(function (flag) {
      if ("ims".indexOf(flag) !== -1 && allowed.indexOf(flag) === -1) allowed += flag;
    });
    return allowed;
  }

  function compileRule(raw) {
    var flags = compileFlags(raw.flags);
    return {
      id: raw.id,
      name: raw.name,
      category: raw.category,
      context: raw.context,
      severity: raw.severity,
      action: raw.action,
      message: raw.message,
      flags: flags,
      validator: raw.validator || "none",
      scope: raw.scope || "match",
      requireAbsent: raw.require_absent || [],
      requirePresent: raw.require_present || [],
      compliance: raw.compliance || [],
      mask: raw.mask || "partial",
      regex: raw._regex || new RegExp(raw.regex, flags + "g")
    };
  }

  function buildRuleset(doc) {
    return {
      version: doc.version,
      updated: doc.updated,
      detectors: doc.detectors.map(compileRule),
      entropy: doc.entropy && doc.entropy.enabled !== false ? doc.entropy : null,
      pricing: doc.pricing || { models: {} },
      budgets: doc.budgets || {}
    };
  }

  function findIn(text, rule, offset, statement) {
    var matches = [];
    var regex = new RegExp(rule.regex.source, rule.regex.flags);
    var m;
    while ((m = regex.exec(text)) !== null) {
      if (m[0] === "") { regex.lastIndex += 1; continue; }
      var value = m[0];
      if (!VALIDATORS[rule.validator](value)) continue;
      if (statement) {
        var haystack = statement.toUpperCase();
        var skip = rule.requireAbsent.some(function (word) {
          return haystack.indexOf(word.toUpperCase()) !== -1;
        });
        if (skip) continue;
        var missing = rule.requirePresent.some(function (word) {
          return haystack.indexOf(word.toUpperCase()) === -1;
        });
        if (missing) continue;
      }
      matches.push({ rule: rule, start: offset + m.index, end: offset + m.index + value.length, value: value });
    }
    return matches;
  }

  function suppressionList(matches) {
    return matches.filter(function (match) {
      for (var i = 0; i < matches.length; i++) {
        var other = matches[i];
        if (other === match) continue;
        if (other.rule.category !== match.rule.category) continue;
        if (other.rule.id === match.rule.id) continue;
        var stronger = ACT[other.rule.action] > ACT[match.rule.action] ||
          (ACT[other.rule.action] === ACT[match.rule.action] && SEV[other.rule.severity] > SEV[match.rule.severity]);
        if (stronger && other.start <= match.start && match.end <= other.end) return false;
      }
      return true;
    });
  }

  function bestPerSpan(matches) {
    var best = new Map();
    matches.forEach(function (match) {
      var key = match.start + ":" + match.end;
      var current = best.get(key);
      if (!current) { best.set(key, match); return; }
      var score = [ACT[match.rule.action], SEV[match.rule.severity]];
      var old = [ACT[current.rule.action], SEV[current.rule.severity]];
      if (score[0] > old[0] || (score[0] === old[0] && score[1] > old[1])) best.set(key, match);
    });
    return Array.from(best.values());
  }

  function scanText(ruleset, text, context) {
    text = text || "";
    var resolved = context === "auto" || !context ? detectContext(text) : context;
    var matches = [];
    var evaluated = 0;
    var source = resolved === "sql" ? maskSqlLiterals(text) : text;
    var statements = resolved === "sql" ? splitStatements(source) : [];
    var detectors = ruleset.detectors.filter(function (rule) {
      return rule.context === "any" || rule.context === resolved;
    });

    detectors.forEach(function (rule) {
      evaluated += 1;
      if (rule.scope === "statement" && resolved === "sql") {
        statements.forEach(function (pair) {
          var offset = pair[0];
          var statement = pair[1];
          matches = matches.concat(findIn(source.substr(offset, statement.length), rule, offset, statement));
        });
        return;
      }
      matches = matches.concat(findIn(source, rule, 0, ""));
    });

    if (ruleset.entropy && resolved === "text") {
      evaluated += 1;
      matches = matches.concat(entropyMatches(ruleset.entropy, source, matches));
    }

    var candidates = suppressionList(bestPerSpan(matches));
    candidates.sort(function (a, b) {
      return a.start - b.start || (a.rule.id < b.rule.id ? -1 : a.rule.id > b.rule.id ? 1 : 0);
    });

    var findings = [];
    var seen = new Set();
    candidates.forEach(function (match) {
      var rule = match.rule;
      var key = rule.id + ":" + match.start + ":" + match.end;
      if (seen.has(key)) return;
      seen.add(key);
      if (findings.length >= MAX_FINDINGS) return;
      var sensitive = SENSITIVE.indexOf(rule.category) !== -1;
      findings.push({
        ruleId: rule.id,
        name: rule.name,
        category: rule.category,
        severity: rule.severity,
        action: rule.action,
        start: match.start,
        end: match.end,
        excerpt: sensitive ? maskValue(match.value, rule.mask) : shorten(match.value, 60),
        message: rule.message,
        compliance: rule.compliance,
        source: rule.entropy ? "entropy" : "regex"
      });
    });

    var decision = "allow";
    findings.forEach(function (finding) {
      if (ACT[finding.action] > ACT[decision]) decision = finding.action;
    });
    var severity = "none";
    findings.forEach(function (finding) {
      if (SEV[finding.severity] > (SEV[severity] || 0)) severity = finding.severity;
    });

    return {
      context: resolved,
      decision: decision,
      exitCode: decision === "block" ? 2 : 0,
      severity: severity,
      findings: findings,
      ruleIds: findings.map(function (finding) { return finding.ruleId; }),
      redactedText: redact(text, candidates),
      rulesEvaluated: evaluated
    };
  }

  var HEX_DIGEST_LENGTHS = [32, 40, 64, 96, 128];

  function isHexDigest(value) {
    if (HEX_DIGEST_LENGTHS.indexOf(value.length) === -1) return false;
    return /^[0-9a-fA-F]+$/.test(value);
  }

  function entropyMatches(spec, text, existing) {
    var covered = existing.map(function (match) { return [match.start, match.end]; });
    var regex = new RegExp("[A-Za-z0-9+/=_-]{" + Math.max(spec.min_length || 24, 8) + ",}", "g");
    var out = [];
    var rule = {
      id: spec.id,
      name: spec.name,
      category: spec.category,
      severity: spec.severity,
      action: spec.action,
      message: spec.message,
      mask: "partial",
      compliance: [],
      entropy: true
    };
    var m;
    while ((m = regex.exec(text)) !== null) {
      var value = m[0];
      if (value.length < (spec.min_length || 24)) continue;
      if (spec.require_digit !== false && !/[0-9]/.test(value)) continue;
      if (!/[A-Za-z]/.test(value)) continue;
      if (new Set(value).size < (spec.min_unique_chars || 12)) continue;
      if (isHexDigest(value)) continue;
      if (shannonEntropy(value) < (spec.threshold || 3.8)) continue;
      var overlaps = covered.some(function (span) {
        return span[0] < m.index + value.length && m.index < span[1];
      });
      if (overlaps) continue;
      out.push({ rule: rule, start: m.index, end: m.index + value.length, value: value });
    }
    return out;
  }

  function redact(text, matches) {
    var sensitive = matches.filter(function (match) {
      return SENSITIVE.indexOf(match.rule.category) !== -1;
    });
    var spans = {};
    sensitive.forEach(function (match) { spans[match.start + ":" + match.end] = match; });
    var ordered = Object.keys(spans)
      .map(function (key) { return key.split(":").map(Number); })
      .sort(function (a, b) { return b[0] - a[0]; });
    var out = text;
    ordered.forEach(function (span) {
      var match = spans[span[0] + ":" + span[1]];
      out = out.slice(0, span[0]) + maskValue(match.value, match.rule.mask) + out.slice(span[1]);
    });
    return out;
  }

  // ---------------------------------------------------------------- pricing
  function resolveModel(pricing, model) {
    var name = (model || "").trim().toLowerCase();
    var prefixes = ["anthropic/", "openai/", "google/", "models/", "openrouter/"];
    prefixes.forEach(function (prefix) {
      if (name.indexOf(prefix) === 0) name = name.slice(prefix.length);
    });
    var models = pricing.models || {};
    if (models[name]) return [name, models[name]];
    var found = null;
    Object.keys(models).forEach(function (candidate) {
      if (found) return;
      if (candidate === "default") return;
      if (name.indexOf(candidate) === 0 || name.indexOf(candidate) !== -1) found = candidate;
    });
    if (found) return [found, models[found]];
    return ["default", models["default"] || { input: 3, output: 15 }];
  }

  function priceCost(pricing, model, inputTokens, outputTokens, cacheRead, cacheWrite) {
    var rates = resolveModel(pricing, model)[1];
    var total = (inputTokens || 0) * (rates.input || 0) +
      (outputTokens || 0) * (rates.output || 0) +
      (cacheRead || 0) * (rates.cache_read || 0) +
      (cacheWrite || 0) * (rates.cache_write || 0);
    return Math.round((total / 1e6) * 1e6) / 1e6;
  }

  var api = {
    buildRuleset: buildRuleset,
    scan: scanText,
    detectContext: detectContext,
    priceCost: priceCost,
    resolveModel: resolveModel,
    maskValue: maskValue,
    shannonEntropy: shannonEntropy,
    luhn: luhn,
    krRrn: krRrn,
    iban: iban,
    maskSqlLiterals: maskSqlLiterals,
    splitStatements: splitStatements
  };

  global.AgentGuard = api;
})(typeof window !== "undefined" ? window : globalThis);
