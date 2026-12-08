import { basename } from 'node:path';
import type { CliFlagRule } from '../contracts.ts';

export interface CliHit {
  start: number;
  end: number;
  value: string;
  ruleId: string;
}

interface ShellToken {
  raw: string;
  value: string;
  valStart: number;
  valEnd: number;
  quoted: boolean;
  isSeparator: boolean;
}

const ENV_ASSIGN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;
const SHELL_WRAPPERS = new Set(['sudo', 'env', 'command', 'nohup', 'time']);

function tokenizeShellLine(text: string, lineStart: number, lineEnd: number): ShellToken[] {
  const tokens: ShellToken[] = [];
  let i = lineStart;

  while (i < lineEnd) {
    while (i < lineEnd && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r')) {
      i++;
    }
    if (i >= lineEnd) break;

    const ch = text[i];
    if (ch === '#') break;

    if (ch === ';' || ch === '|') {
      if (ch === '|' && text[i + 1] === '|') {
        tokens.push({
          raw: '||',
          value: '||',
          valStart: i,
          valEnd: i + 2,
          quoted: false,
          isSeparator: true,
        });
        i += 2;
      } else {
        tokens.push({
          raw: ch,
          value: ch,
          valStart: i,
          valEnd: i + 1,
          quoted: false,
          isSeparator: true,
        });
        i += 1;
      }
      continue;
    }
    if (ch === '&' && text[i + 1] === '&') {
      tokens.push({
        raw: '&&',
        value: '&&',
        valStart: i,
        valEnd: i + 2,
        quoted: false,
        isSeparator: true,
      });
      i += 2;
      continue;
    }

    const tokStart = i;
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      const innerStart = i;
      let val = '';
      while (i < lineEnd) {
        if (quote === '"' && text[i] === '\\' && i + 1 < lineEnd) {
          val += text[i + 1];
          i += 2;
          continue;
        }
        if (text[i] === quote) break;
        val += text[i];
        i++;
      }
      const innerEnd = i;
      if (i < lineEnd && text[i] === quote) i++;
      tokens.push({
        raw: text.slice(tokStart, i),
        value: val,
        valStart: innerStart,
        valEnd: innerEnd,
        quoted: true,
        isSeparator: false,
      });
      continue;
    }

    let val = '';
    const valStart = i;
    let valEnd = i;
    let quoted = false;

    while (i < lineEnd) {
      const c = text[i];
      if (c === ' ' || c === '\t' || c === '\r' || c === ';' || c === '|') break;
      if (c === '&' && text[i + 1] === '&') break;
      if (c === '\\' && i + 1 < lineEnd) {
        val += text[i + 1];
        i += 2;
        valEnd = i;
        continue;
      }
      if (c === '"' || c === "'") {
        const q = c;
        i++;
        while (i < lineEnd) {
          if (q === '"' && text[i] === '\\' && i + 1 < lineEnd) {
            val += text[i + 1];
            i += 2;
            continue;
          }
          if (text[i] === q) {
            i++;
            break;
          }
          val += text[i];
          i++;
        }
        valEnd = i;
        quoted = true;
        continue;
      }
      val += c;
      i++;
      valEnd = i;
    }

    tokens.push({
      raw: text.slice(tokStart, i),
      value: val,
      valStart,
      valEnd,
      quoted,
      isSeparator: false,
    });
  }

  return tokens;
}

function emitFlagValueHit(
  flag: string,
  val: string,
  vStart: number,
  vEnd: number,
  ruleId: string,
  headers: Set<string>,
  hits: CliHit[],
): void {
  if (val.length === 0 || vEnd <= vStart) return;

  // For HTTP header flags (-H / --header), mask only configured sensitive headers.
  if (flag === '-H' || flag === '--header') {
    const colon = val.indexOf(':');
    if (colon <= 0) return;
    const hName = val.slice(0, colon).trim().toLowerCase();
    if (!headers.has(hName)) return;
    let hValStart = vStart + colon + 1;
    while (hValStart < vEnd && (val[hValStart - vStart] === ' ' || val[hValStart - vStart] === '\t')) {
      hValStart++;
    }
    const hVal = val.slice(hValStart - vStart).trimEnd();
    if (hVal.length === 0) return;
    if (hName === 'authorization' || hName === 'proxy-authorization') {
      const m = /^(?:Bearer|Basic|Token|Digest|ApiKey)\s+(.+)$/i.exec(hVal);
      if (m && m[1].trim().length > 0) {
        const offset = hVal.indexOf(m[1]);
        hits.push({
          start: hValStart + offset,
          end: hValStart + offset + m[1].trimEnd().length,
          value: m[1].trimEnd(),
          ruleId,
        });
        return;
      }
    }
    hits.push({
      start: hValStart,
      end: hValStart + hVal.length,
      value: hVal,
      ruleId,
    });
    return;
  }

  // For user:password or user%password flags, mask only the password part when separator exists.
  if (flag === '-u' || flag === '--user' || flag === '-U' || flag === '--proxy-user') {
    const sep = val.includes(':') ? val.indexOf(':') : val.indexOf('%');
    if (sep !== -1) {
      const pw = val.slice(sep + 1);
      if (pw.length > 0) {
        hits.push({
          start: vStart + sep + 1,
          end: vEnd,
          value: pw,
          ruleId,
        });
      }
      return;
    }
  }

  hits.push({ start: vStart, end: vEnd, value: val, ruleId });
}

function extractCommandSegmentHits(
  segment: ShellToken[],
  rulesByCommand: Map<string, (CliFlagRule & { ruleId: string })[]>,
  headers: Set<string>,
  hits: CliHit[],
): void {
  let idx = 0;
  while (idx < segment.length) {
    const v = segment[idx].value;
    if (ENV_ASSIGN_RE.test(v)) {
      idx++;
      continue;
    }
    if (SHELL_WRAPPERS.has(basename(v))) {
      idx++;
      while (idx < segment.length && segment[idx].value.startsWith('-')) {
        idx++;
      }
      continue;
    }
    break;
  }
  if (idx >= segment.length) return;

  const cmdName = basename(segment[idx].value);
  const candidateRules = rulesByCommand.get(cmdName);
  if (!candidateRules || candidateRules.length === 0) return;

  const rest = segment.slice(idx + 1);
  if (rest.length === 0) return;

  for (const rule of candidateRules) {
    let argStart = 0;
    if (rule.subcommand) {
      const subParts = rule.subcommand.trim().split(/\s+/);
      let matchedParts = 0;
      let scanIdx = 0;
      while (scanIdx < rest.length && matchedParts < subParts.length) {
        const tokVal = rest[scanIdx].value;
        if (tokVal === subParts[matchedParts]) {
          matchedParts++;
          scanIdx++;
          if (matchedParts === subParts.length) {
            argStart = scanIdx;
            break;
          }
        } else if (tokVal.startsWith('-')) {
          scanIdx++;
        } else {
          break;
        }
      }
      if (matchedParts < subParts.length) continue;
    }

    const flagSet = new Set(rule.flags);
    for (let i = argStart; i < rest.length; i++) {
      const tok = rest[i];
      if (flagSet.has(tok.value)) {
        const next = rest[i + 1];
        if (next && next.value.length > 0 && (next.quoted || !next.value.startsWith('-'))) {
          emitFlagValueHit(
            tok.value,
            next.value,
            next.valStart,
            next.valEnd,
            rule.ruleId,
            headers,
            hits,
          );
          i++;
        }
        continue;
      }

      const eq = tok.raw.indexOf('=');
      if (eq > 0) {
        const flagPart = tok.raw.slice(0, eq);
        if (flagSet.has(flagPart)) {
          let vStart = tok.valStart + eq + 1;
          let vEnd = tok.valEnd;
          let val = tok.value.slice(eq + 1);
          const rawRhs = tok.raw.slice(eq + 1);
          if (
            rawRhs.length >= 2 &&
            ((rawRhs.startsWith('"') && rawRhs.endsWith('"')) ||
              (rawRhs.startsWith("'") && rawRhs.endsWith("'")))
          ) {
            vStart = tok.valStart + eq + 2;
            vEnd = tok.valStart + tok.raw.length - 1;
            val = rawRhs.slice(1, -1);
          }
          emitFlagValueHit(flagPart, val, vStart, vEnd, rule.ruleId, headers, hits);
        }
      }
    }
  }
}

export function scanCliFlags(
  text: string,
  rules: (CliFlagRule & { ruleId: string })[],
  headers: Set<string>,
): CliHit[] {
  if (rules.length === 0) return [];

  const rulesByCommand = new Map<string, (CliFlagRule & { ruleId: string })[]>();
  for (const r of rules) {
    const list = rulesByCommand.get(r.command);
    if (list) list.push(r);
    else rulesByCommand.set(r.command, [r]);
  }

  const hits: CliHit[] = [];
  let lineStart = 0;

  while (lineStart <= text.length) {
    let lineEnd = text.indexOf('\n', lineStart);
    if (lineEnd === -1) lineEnd = text.length;

    const tokens = tokenizeShellLine(text, lineStart, lineEnd);
    let segStart = 0;
    for (let i = 0; i <= tokens.length; i++) {
      if (i === tokens.length || tokens[i].isSeparator) {
        if (i > segStart) {
          extractCommandSegmentHits(
            tokens.slice(segStart, i),
            rulesByCommand,
            headers,
            hits,
          );
        }
        segStart = i + 1;
      }
    }

    if (lineEnd === text.length) break;
    lineStart = lineEnd + 1;
  }

  return hits;
}
