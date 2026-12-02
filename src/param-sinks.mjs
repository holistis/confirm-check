// param-sinks.mjs -- finds tool PARAMETERS that are shown to a human inside a
// confirmation/approval function without a sanitize step.
//
// Why a second rule: the standalone rule in detector.mjs looks at text-like
// variable names (message, subject, description, ...). Tool parameters are
// different. A tool name or description usually comes from the developer or
// from a trusted tool server. The parameters are written by the language
// model, so a prompt injection can steer them. A confirmation screen that
// prints them raw can be spoofed with ANSI escapes or markup.
//
// How it works, in short:
//   1. Find functions whose NAME says "confirm / approve / display tool ...".
//   2. Inside such a function (until the next line at the same or a lower
//      indent), walk the statements in order and keep a small taint map:
//        - a variable named like a parameter bag (params, tool_args, kwargs,
//          input_data, ...) is tainted by name,
//        - the key and value of a loop over a tainted variable are tainted,
//        - an assignment from a tainted value taints the target, unless a
//          sanitize call wraps the tainted part.
//   3. A statement is a sink when a tainted name that is NOT wrapped in a
//      sanitize call is printed, put in an f-string / template literal /
//      format call / concatenation, or rendered as a JSX child.
//
// This is a one-pass, same-function heuristic. It is not a dataflow engine.
// See README, "What this does not recognize".

const MAX_LINE = 2000 // longer lines are skipped (minified or generated code)
const MAX_STMT = 6000 // cap on one joined multi-line statement
const MAX_JOIN = 40 // cap on lines joined into one statement
const MAX_SCOPE_LINES = 150 // cap on one function body
const MAX_STATEMENTS = 400000 // cap per file, keeps hostile input bounded (a real file stays far below this)

const LANGS = new Set(['python', 'rust', 'go', 'js', 'tsx'])

// ---------- names ----------

// Normalized (lowercase, no underscores) names of variables that hold tool
// parameters. camelCase and snake_case both normalize to the same key.
const PARAM_NAMES = new Set([
  'params',
  'parameters',
  'toolparams',
  'toolparameters',
  'args',
  'arguments',
  'kwargs',
  'toolargs',
  'toolarguments',
  'toolinput',
  'inputdata',
])

export function isParamName(name) {
  return PARAM_NAMES.has(name.replace(/_/g, '').toLowerCase())
}

// Function names that show a confirmation, approval or tool call to a human.
// Compared after removing underscores and lowercasing, so display_tool_info
// and displayToolInfo are the same. A bare "prompt" only counts as a whole
// name, because system_prompt / build_prompt build LLM prompts, not UI.
const FN_NAME_WORDS =
  /confirm|approv|proceed|elicit|displaytool|showtool|rendertool|toolinfo|toolcalldisplay|askuser|askhuman|askpermission|askconfirm|askapproval|requestpermission|permissionprompt|permissiondialog|permissionrequest|prompt(?:user|human|confirm|approval|permission|yesno|for)|(?:user|human)prompt/

export function isConfirmFnName(name) {
  const n = name.replace(/_/g, '').toLowerCase()
  return n === 'prompt' || FN_NAME_WORDS.test(n)
}

// A call whose NAME says it cleans terminal text. Matched on the last
// segment of the call, anywhere in the name, so _strip_control_characters,
// stripAnsi, markup.escape and sanitize_terminal_line all count.
// Not counted on purpose: a bare strip() (whitespace only), re.escape
// (regex escaping), unescape (the opposite), json.dumps / JSON.stringify /
// repr (escape some control characters, not all of them).
const SANITIZER_NAME = /saniti[sz]|strip_?ansi|strip_?control|strip_?vt|remove_?control|escape|scrub|strip_bash_lc/i

export function isSanitizerName(last, full) {
  if (/^un/i.test(last) && /escape/i.test(last)) return false
  if (/^re\./.test(full)) return false
  return SANITIZER_NAME.test(last)
}

// Calls that only measure a value; the value itself is not shown.
const NEUTRAL_CALLS = new Set(['len', 'bool', 'isinstance', 'callable'])
// A hash or digest of the parameters (an approval cache key) is not shown.
const HASH_CALL = /^(?:\w*hash\w*|sha\d*|md5|blake2\w*|crc32|digest|hexdigest|uuid\w*)$/i
const NEUTRAL_AFTER = /^\s*\.\s*(?:len|length|size|count)\b/
// A value used as a condition ("params && ...", "x if params else y") is
// tested, not shown.
const CONDITION_AFTER = /^\s*(?:&&|\?(?![?.])|===|!==|==|!=|\b(?:if|else|and|or|is|in)\b)/

// A call that renders or formats text. Matched on the call name only.
const SINK_CALL_NAME = /^_*(?:[fse]?print\w*|write\w*|echo\w*|queue|panic|errorf|format|\w*_(?:print|write|echo|output)\w*|\w*output\w*)$/i
const CONSOLE_MEMBERS = new Set(['log', 'info', 'warn', 'error', 'debug'])
const DEF_WORDS = new Set(['def', 'fn', 'function', 'func', 'class'])
const LOG_ROOTS = new Set(['logger', 'logging', 'log', 'tracing', 'slog'])
const LOG_MACROS = new Set(['debug', 'info', 'warn', 'error', 'trace'])
const BIND_SKIP = new Set(['ref', 'mut', 'const', 'let', 'var', 'in', 'of', 'self', 'this', '_'])

// ---------- masking ----------

// Returns the statement text with the CONTENT of string literals and
// comments blanked out (same length, newlines kept), so words inside a
// string such as "Arguments:" are never read as variable names. Code that is
// interpolated into a string stays visible and is flagged in `flag`:
// f-string {...}, template literal ${...}, Rust "{name}", and JSX children
// {...}. The opening and closing quote characters stay visible so a later
// check can see that a string literal sits next to a "+" or a "%".
class Masker {
  constructor(src, lang) {
    this.s = src
    this.n = src.length
    this.lang = lang
    this.jsx = lang === 'tsx'
    this.out = new Array(this.n)
    for (let i = 0; i < this.n; i++) this.out[i] = src.charCodeAt(i) === 10 ? '\n' : ' '
    this.flag = new Uint8Array(this.n)
    this.interp = 0
    this.depth = 0
    this.open = false // a multi-line string was still open at the end
  }

  reveal(i) {
    this.out[i] = this.s[i]
    if (this.interp > 0) this.flag[i] = 1
  }

  // Scans code from i. In 'brace' mode it stops at the "}" that closes the
  // brace the caller already consumed, and returns that index.
  scanCode(i, mode) {
    if (++this.depth > 40) {
      this.depth--
      return this.n
    }
    const s = this.s
    const n = this.n
    let braces = 0
    while (i < n) {
      const c = s[i]
      if (this.interp === 0) {
        if (this.lang === 'python') {
          if (c === '#') {
            while (i < n && s[i] !== '\n') i++
            continue
          }
        } else if (c === '/' && s[i + 1] === '/') {
          while (i < n && s[i] !== '\n') i++
          continue
        } else if (c === '/' && s[i + 1] === '*') {
          const e = s.indexOf('*/', i + 2)
          i = e < 0 ? n : e + 2
          continue
        }
      }
      if (c === '"' || c === "'" || (c === '`' && (this.lang === 'js' || this.lang === 'tsx' || this.lang === 'go'))) {
        i = this.scanString(i)
        continue
      }
      if (this.jsx && c === '<' && this.jsxStartAt(i)) {
        i = this.scanJsx(i)
        continue
      }
      if (c === '{') {
        braces++
      } else if (c === '}') {
        if (mode === 'brace' && braces === 0) {
          this.depth--
          return i
        }
        braces--
      }
      this.reveal(i)
      i++
    }
    this.depth--
    return n
  }

  // Scans an interpolation that starts at j (just after the opening brace).
  // Returns the index after the closing brace.
  scanInterp(j) {
    this.interp++
    const end = this.scanCode(j, 'brace')
    this.interp--
    return end < this.n ? end + 1 : this.n
  }

  scanString(i) {
    if (this.lang === 'python') return this.scanPyString(i)
    if (this.lang === 'rust') return this.scanRustString(i)
    if (this.lang === 'go') return this.scanGoString(i)
    return this.scanJsString(i)
  }

  scanPyString(i) {
    const s = this.s
    const n = this.n
    const q = s[i]
    let p = i - 1
    let k = 0
    let isF = false
    while (p >= 0 && k < 3 && /[rRbBuUfF]/.test(s[p])) {
      if (s[p] === 'f' || s[p] === 'F') isF = true
      p--
      k++
    }
    if (p >= 0 && /\w/.test(s[p])) isF = false
    const triple = s[i + 1] === q && s[i + 2] === q
    this.reveal(i)
    let j = i + (triple ? 3 : 1)
    while (j < n) {
      const c = s[j]
      if (c === '\\') {
        j += 2
        continue
      }
      if (triple) {
        if (c === q && s[j + 1] === q && s[j + 2] === q) {
          this.reveal(j + 2)
          return j + 3
        }
      } else {
        if (c === q) {
          this.reveal(j)
          return j + 1
        }
        if (c === '\n') return j
      }
      if (isF && c === '{') {
        if (s[j + 1] === '{') {
          j += 2
          continue
        }
        j = this.scanInterp(j + 1)
        continue
      }
      j++
    }
    this.open = triple
    return n
  }

  scanJsString(i) {
    const s = this.s
    const n = this.n
    const q = s[i]
    const tpl = q === '`'
    this.reveal(i)
    let j = i + 1
    while (j < n) {
      const c = s[j]
      if (c === '\\') {
        j += 2
        continue
      }
      if (c === q) {
        this.reveal(j)
        return j + 1
      }
      if (!tpl && c === '\n') return j
      if (tpl && c === '$' && s[j + 1] === '{') {
        j = this.scanInterp(j + 2)
        continue
      }
      j++
    }
    if (tpl) this.open = true
    return n
  }

  scanGoString(i) {
    const s = this.s
    const n = this.n
    const q = s[i]
    this.reveal(i)
    let j = i + 1
    while (j < n) {
      const c = s[j]
      if (q !== '`' && c === '\\') {
        j += 2
        continue
      }
      if (c === q) {
        this.reveal(j)
        return j + 1
      }
      if (q !== '`' && c === '\n') return j
      j++
    }
    if (q === '`') this.open = true
    return n
  }

  scanRustString(i) {
    const s = this.s
    const n = this.n
    const q = s[i]
    if (q === "'") {
      // a char literal ('x', '\n') versus a lifetime ('a)
      const m = /^'(?:\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)|[^\\'])'/.exec(s.slice(i, i + 14))
      if (m) return i + m[0].length
      this.reveal(i)
      return i + 1
    }
    let hashes = 0
    let p = i - 1
    while (p >= 0 && s[p] === '#') {
      hashes++
      p--
    }
    const raw = p >= 0 && s[p] === 'r' && !(p > 0 && /[\w]/.test(s[p - 1]) && s[p - 1] !== 'b')
    this.reveal(i)
    let j = i + 1
    while (j < n) {
      const c = s[j]
      if (!raw && c === '\\') {
        j += 2
        continue
      }
      if (c === '"') {
        if (!raw) {
          this.reveal(j)
          return j + 1
        }
        if (s.startsWith('#'.repeat(hashes), j + 1)) {
          this.reveal(j)
          return j + 1 + hashes
        }
      }
      if (c === '{') {
        if (s[j + 1] === '{') {
          j += 2
          continue
        }
        // inline capture: "{name}" or "{name:?}"
        const m = /^[A-Za-z_][\w]*/.exec(s.slice(j + 1, j + 80))
        if (m) {
          this.interp++
          for (let k = 0; k < m[0].length; k++) this.reveal(j + 1 + k)
          this.interp--
          const e = s.indexOf('}', j)
          j = e < 0 ? n : e + 1
          continue
        }
      }
      j++
    }
    this.open = true
    return n
  }

  // JSX: only "{...}" children are code. Tag names, attribute names and the
  // text between tags are blanked.
  jsxStartAt(i) {
    const s = this.s
    let p = i - 1
    while (p >= 0 && isWs(s[p])) p--
    if (p >= 0) {
      const pc = s[p]
      if (!'(,=?:&|{>[;!'.includes(pc) && !/\breturn$/.test(s.slice(Math.max(0, p - 6), p + 1))) return false
    }
    return /^(?:>|[A-Za-z][\w.:-]*(?=[\s>/]))/.test(s.slice(i + 1, i + 80))
  }

  scanJsx(i) {
    if (++this.depth > 40) {
      this.depth--
      return this.n
    }
    const s = this.s
    const n = this.n
    let j = i + 1
    if (s[j] === '>') {
      j++
    } else {
      while (j < n && /[\w.:-]/.test(s[j])) j++
      for (;;) {
        if (j >= n) {
          this.depth--
          return n
        }
        const c = s[j]
        if (c === '{') {
          // an attribute value: visible, but not a child, so never a sink
          const saved = this.interp
          this.interp = 0
          const e = this.scanCode(j + 1, 'brace')
          this.interp = saved
          j = e < n ? e + 1 : n
          continue
        }
        if (c === '"' || c === "'") {
          const e = s.indexOf(c, j + 1)
          j = e < 0 ? n : e + 1
          continue
        }
        if (c === '/' && s[j + 1] === '>') {
          this.depth--
          return j + 2
        }
        if (c === '>') {
          j++
          break
        }
        j++
      }
    }
    while (j < n) {
      const c = s[j]
      if (c === '<') {
        if (s[j + 1] === '/') {
          const e = s.indexOf('>', j)
          this.depth--
          return e < 0 ? n : e + 1
        }
        // inside children, "<" followed by a tag name is always an element
        if (/^(?:>|[A-Za-z][\w.:-]*(?=[\s>/]))/.test(s.slice(j + 1, j + 80))) {
          j = this.scanJsx(j)
          continue
        }
        j++
        continue
      }
      if (c === '{') {
        j = this.scanInterp(j + 1)
        continue
      }
      j++
    }
    this.depth--
    return n
  }
}

export function maskStrings(src, lang) {
  const m = new Masker(src, lang)
  let start = 0
  if (m.jsx) {
    // a line that starts with "{" in a JSX file is usually a child expression
    const first = src.search(/\S/)
    if (first >= 0 && src[first] === '{') start = m.scanInterp(first + 1)
  }
  m.scanCode(start, 'top')
  return { text: m.out.join(''), flag: m.flag, open: m.open }
}

// ---------- tokens and ranges ----------

const isWs = (c) => c === ' ' || c === '\t' || c === '\n' || c === '\r'

function tokenize(text) {
  const toks = []
  const re = /[A-Za-z_$][\w$]*/g
  let m
  while ((m = re.exec(text))) {
    const idx = m.index
    if (idx > 0 && /[\w$]/.test(text[idx - 1])) continue // part of a number like 1e5
    const end = idx + m[0].length
    let p = idx - 1
    while (p >= 0 && isWs(text[p])) p--
    const afterDot = p >= 0 && text[p] === '.' && !(p > 0 && text[p - 1] === '.')
    let q = end
    while (q < text.length && isWs(text[q])) q++
    const next = text[q] || ''
    const next2 = text[q + 1] || ''
    let callOpen = -1
    if (next === '(') callOpen = q
    else if (next === '!' && next2 === '(') callOpen = q + 1
    const prev = toks.length ? toks[toks.length - 1] : null
    const connected = afterDot && prev && /^[\s.]*$/.test(text.slice(prev.end, idx))
    toks.push({
      name: m[0],
      idx,
      end,
      afterDot,
      dotPos: afterDot ? p : -1,
      next,
      next2,
      nextIdx: q,
      callOpen,
      prevTok: connected ? prev : null,
      prevName: prev ? prev.name : '',
      chain: connected ? prev.chain + '.' + m[0] : m[0],
    })
  }
  return toks
}

// Index of the ")" that matches the "(" at openIdx, or text.length.
function matchParen(text, openIdx) {
  let depth = 0
  for (let i = openIdx; i < text.length; i++) {
    const c = text[i]
    if (c === '(') depth++
    else if (c === ')') {
      depth--
      if (depth === 0) return i
    }
  }
  return text.length
}

// Start index of the member chain / call chain that ends right before `end`.
function receiverStart(text, end) {
  let i = end - 1
  for (;;) {
    while (i >= 0 && isWs(text[i])) i--
    if (i < 0) return 0
    const c = text[i]
    if (c === ')' || c === ']') {
      let depth = 0
      while (i >= 0) {
        const d = text[i]
        if (d === ')' || d === ']') depth++
        else if (d === '(' || d === '[') {
          depth--
          if (depth === 0) break
        }
        i--
      }
      if (i < 0) return 0
      i--
      continue
    }
    if (/[\w$]/.test(c)) {
      while (i >= 0 && /[\w$]/.test(text[i])) i--
      let j = i
      while (j >= 0 && isWs(text[j])) j--
      if (j >= 0 && text[j] === '.') {
        i = j - 1
        continue
      }
      return i + 1
    }
    return i + 1
  }
}

function coveredRanges(text, toks, onlySanitizers = false) {
  const ranges = []
  for (const t of toks) {
    if (t.callOpen < 0 || t.next === '!') continue
    const san = isSanitizerName(t.name, t.chain)
    const neutral = !onlySanitizers && ((!t.afterDot && NEUTRAL_CALLS.has(t.name)) || HASH_CALL.test(t.name))
    if (!san && !neutral) continue
    ranges.push([t.callOpen + 1, matchParen(text, t.callOpen)])
    // method style: value.strip_ansi() covers the receiver
    if (san && t.afterDot) ranges.push([receiverStart(text, t.dotPos), t.dotPos])
  }
  return ranges
}

const inRanges = (idx, ranges) => ranges.some(([a, b]) => idx >= a && idx < b)

// ---------- taint ----------

const isTaintedName = (name, state) => (state.has(name) ? state.get(name) : isParamName(name))

function taintedOccurrences(text, toks, covered, state, from) {
  const out = []
  for (const t of toks) {
    if (t.idx < from) continue
    if (t.callOpen >= 0) continue // a function or method name, not data
    if (t.next === '=' && t.next2 !== '=' && t.next2 !== '>') continue // keyword argument or assignment target
    if (!isTaintedName(t.name, state)) continue
    const after = text.slice(t.end, t.end + 24)
    if (NEUTRAL_AFTER.test(after) || CONDITION_AFTER.test(after)) continue
    if (inRanges(t.idx, covered)) continue
    out.push(t)
  }
  return out
}

function bindNames(patternText) {
  const names = []
  const parts = []
  let depth = 0
  let cur = ''
  for (const ch of patternText) {
    if ('([{'.includes(ch)) depth++
    else if (')]}'.includes(ch)) depth--
    if (ch === ',' && depth === 0) {
      parts.push(cur)
      cur = ''
    } else cur += ch
  }
  parts.push(cur)
  for (let part of parts) {
    let d = 0
    let cut = part.length
    for (let i = 0; i < part.length; i++) {
      const ch = part[i]
      if ('([{'.includes(ch)) d++
      else if (')]}'.includes(ch)) d--
      else if (ch === ':' && d === 0) {
        cut = i
        break
      }
    }
    part = part.slice(0, cut)
    const eq = part.indexOf('=')
    if (eq >= 0) part = part.slice(0, eq)
    for (const m of part.matchAll(/[A-Za-z_$][\w$]*/g)) if (!BIND_SKIP.has(m[0])) names.push(m[0])
  }
  return names
}

// Loops and callbacks: the key and value of a loop over a tainted value are
// tainted. The binding is not scoped to the loop body (see README).
// Returns the ranges that must not count as "shown" themselves: the loop
// pattern (k, v) and, when the loop is over a tainted value, the iterated
// expression. Only the loop variables carry the taint from there on.
function applyBindings(text, toks, covered, state, lang) {
  const consumed = []
  const tainted = (from, to) => taintedOccurrences(text, toks, covered, state, from).some((t) => t.idx < to)
  const bind = (m, group, srcFrom, srcTo) => {
    const isTainted = tainted(srcFrom, srcTo)
    const [a, b] = m.indices[group]
    consumed.push([a, b])
    if (isTainted) consumed.push([srcFrom, srcTo])
    for (const n of bindNames(m[group])) state.set(n, isTainted)
  }
  let m
  if (lang === 'python') {
    const re = /\bfor\s+([A-Za-z_(*][\w\s,()*[\]]*?)\s+in\s+/dg
    while ((m = re.exec(text))) bind(m, 1, m.index + m[0].length, text.length)
  } else if (lang === 'rust') {
    const loop = /\bfor\s+(.+?)\s+in\s+/dg
    while ((m = loop.exec(text))) bind(m, 1, m.index + m[0].length, text.length)
    const closure = /\.\s*(?:map|for_each|filter_map|flat_map|filter|fold|and_then|inspect)\s*\(\s*(?:move\s*)?\|([^|]*)\|/dg
    while ((m = closure.exec(text))) bind(m, 1, receiverStart(text, m.index), m.index)
  } else if (lang === 'go') {
    const re = /\bfor\s+([\w\s,]+?)\s*:?=\s*range\s+/dg
    while ((m = re.exec(text))) bind(m, 1, m.index + m[0].length, text.length)
  } else {
    const loop = /\bfor\s*(?:await\s*)?\(\s*(?:(?:const|let|var)\s+)?(.+?)\s+(?:of|in)\s+/dg
    while ((m = loop.exec(text))) bind(m, 1, m.index + m[0].length, text.length)
    const cb =
      /\.\s*(?:map|forEach|flatMap|filter|reduce|some|every|find|findLast)\s*\(\s*(?:async\s*)?(?:\(([^()]*(?:\([^()]*\)[^()]*)*)\)|([A-Za-z_$][\w$]*))\s*=>/dg
    while ((m = cb.exec(text))) bind(m, m[1] !== undefined ? 1 : 2, receiverStart(text, m.index), m.index)
  }
  return consumed
}

// First top-level "=" that is an assignment. Returns the target names and the
// index where the right-hand side starts.
function parseAssignment(text) {
  let depth = 0
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if ('([{'.includes(c)) depth++
    else if (')]}'.includes(c)) depth--
    else if (c === '=' && depth === 0) {
      const prev = text[i - 1] || ''
      const next = text[i + 1] || ''
      if (next === '=' || next === '>' || '!<>='.includes(prev)) continue
      let lhs = text.slice(0, i)
      const augmented = /[+\-*/|&^%]$/.test(lhs)
      lhs = lhs.replace(/[+\-*/|&^%:]$/, '')
      if (/\(/.test(lhs.replace(/\[[^\]]*\]/g, ''))) return null // a call on the left: not a plain target
      const names = assignTargets(lhs)
      if (!names.length) return null
      return { names, rhsStart: i + 1, augmented, subscript: /[A-Za-z_$\]]\s*\[/.test(lhs) }
    }
  }
  return null
}

function assignTargets(lhs) {
  let t = lhs.replace(/\b(?:export|const|let|var|mut)\b/g, ' ').trim()
  t = t.replace(/\b(?:self|this)\s*\./g, '')
  if (/^[\[({]/.test(t)) return [...t.matchAll(/[A-Za-z_$][\w$]*/g)].map((m) => m[0]).filter((x) => !BIND_SKIP.has(x))
  const br = t.indexOf('[')
  if (br > 0) t = t.slice(0, br)
  // cut a type annotation ("name: dict") but keep "a, b"
  const colon = t.indexOf(':')
  if (colon >= 0) t = t.slice(0, colon)
  return [...t.matchAll(/[A-Za-z_$][\w$]*/g)].map((m) => m[0]).filter((x) => !BIND_SKIP.has(x))
}

// ---------- sinks ----------

function isCallSink(t) {
  if (t.callOpen < 0) return false
  if (DEF_WORDS.has(t.prevName)) return false // a definition, not a call
  if (t.afterDot) {
    if (t.prevTok && t.prevTok.name === 'console' && CONSOLE_MEMBERS.has(t.name)) return true
  }
  return SINK_CALL_NAME.test(t.name)
}

// Returns the text index of the earliest sign that a tainted value is shown,
// or -1. The index is used to report the right physical line of a statement
// that spans several lines.
function findSink(text, flag, occs, toks) {
  let best = -1
  let viaOutput = false
  const note = (idx) => {
    if (best < 0 || idx < best) best = idx
  }
  for (const o of occs) if (flag[o.idx]) note(o.idx) // interpolated into an f-string, template or JSX child
  for (const t of toks) {
    if (!isCallSink(t)) continue
    const end = matchParen(text, t.callOpen)
    if (occs.some((o) => o.idx > t.callOpen && o.idx < end)) {
      note(t.idx)
      viaOutput = true
    }
  }
  const pct = /["']\s*%\s*[(\w]/.exec(text) // "..." % (a, b)
  if (pct && occs.some((o) => o.idx > pct.index)) note(pct.index)
  const cat = /["'`]\s*\+(?!=)|\+\s*[A-Za-z]{0,2}["'`]/.exec(text) // "..." + value
  if (cat) note(cat.index)
  return { at: best, viaOutput }
}

function isNonRenderStatement(text, toks) {
  const t = text.trim()
  if (/^(?:raise|throw|assert)\b/.test(t)) return true
  const first = toks[0]
  if (!first || text.slice(0, first.idx).trim() !== '') return false
  const root = first.chain.split('.')[0]
  if (LOG_ROOTS.has(root) || (first.name === 'self' && toks[1] && LOG_ROOTS.has(toks[1].name))) return true
  if (LOG_MACROS.has(first.name) && first.next === '!') return true
  return false
}

const CONTAINER_ADD = new Set(['append', 'extend', 'add', 'push', 'push_str', 'insert', 'write_str', 'WriteString', 'Append'])

// `pending` holds hits where the value was only built into a variable or a list
// (name = f"...{v}", rows.append(f"...{v}")). They become final unless the
// variable later goes through a sanitize call in the same function.
function processStatement(stmt, lineNo, state, lang, hits, pending) {
  const { text, flag } = maskStrings(stmt, lang)
  const toks = tokenize(text)
  if (!toks.length) return
  const covered = coveredRanges(text, toks)
  const consumed = applyBindings(text, toks, covered, state, lang)
  // a variable that goes through a sanitize call here no longer needs a pending hit
  const sanRanges = coveredRanges(text, toks, true)
  if (pending.length && sanRanges.length) {
    for (const t of toks) {
      if (t.callOpen >= 0 || !inRanges(t.idx, sanRanges)) continue
      for (const p of pending) if (p.owner === t.name) p.cancelled = true
    }
  }
  if (isNonRenderStatement(text, toks)) return
  // a loop header such as Go's "for k, v := range x" is a binding, not an assignment
  const asg = /^\s*(?:async\s+)?for\b/.test(text) ? null : parseAssignment(text)
  const from = asg ? asg.rhsStart : 0
  const occs = taintedOccurrences(text, toks, covered, state, from).filter((t) => !inRanges(t.idx, consumed))
  if (!occs.length) {
    if (asg && !asg.augmented && !asg.subscript) for (const n of asg.names) state.set(n, false)
    return
  }
  const { at, viaOutput } = findSink(text, flag, occs, toks)
  if (at >= 0) {
    const names = [...new Set(occs.map((t) => t.name))]
    let offset = 0
    for (let k = 0; k < at; k++) if (stmt.charCodeAt(k) === 10) offset++
    const physical = stmt.split('\n')
    const shown = physical.length === 1 ? stmt.trim() : offset === 0 ? stmt.replace(/\s+/g, ' ').trim() : physical[offset].trim()
    const hit = { line: lineNo + offset, text: shown.length > 160 ? shown.slice(0, 157) + '...' : shown, names }
    const owner = viaOutput ? null : asg && !asg.subscript ? asg.names[0] : containerOwner(toks, text, occs)
    if (owner) pending.push({ hit, owner, cancelled: false })
    else hits.push(hit)
    return // reported at the first sink; the value is not followed any further
  }
  if (asg) {
    for (const n of asg.names) state.set(n, true)
    return
  }
  // list.append(tainted) and similar: the container now holds tainted data
  const owner = containerOwner(toks, text, occs)
  if (owner) state.set(owner, true)
}

// The list or buffer that a tainted value is added to: rows.append(x), b.WriteString(x).
function containerOwner(toks, text, occs) {
  for (const t of toks) {
    if (t.callOpen >= 0 && t.afterDot && t.prevTok && CONTAINER_ADD.has(t.name)) {
      const end = matchParen(text, t.callOpen)
      if (occs.some((o) => o.idx > t.callOpen && o.idx < end)) return t.prevTok.name
    }
  }
  return null
}

// ---------- functions and scopes ----------

function indentOf(line) {
  const m = /^[ \t]*/.exec(line)
  return m[0].length
}

function bracketDepth(text) {
  let d = 0
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (c === '(' || c === '[') d++
    else if (c === ')' || c === ']') d--
  }
  return d
}

// One logical statement: the line plus continuation lines while a bracket or
// a multi-line string is still open.
function joinStatement(lines, i, lang) {
  let text = lines[i]
  if (text.length > MAX_LINE) return { text: '', endIdx: i }
  let endIdx = i
  for (;;) {
    const m = maskStrings(text, lang)
    if ((bracketDepth(m.text) <= 0 && !m.open) || endIdx - i >= MAX_JOIN || endIdx + 1 >= lines.length) break
    // a line that ends in "{" opens a block (a callback body): the next line is a new statement
    if (lang !== 'python' && !m.open && /\{\s*$/.test(m.text)) break
    const nextLine = lines[endIdx + 1]
    if (nextLine.length > MAX_LINE || text.length + nextLine.length > MAX_STMT) break
    text += '\n' + nextLine
    endIdx++
  }
  return { text, endIdx }
}

// Name of the function defined on this line, or null.
function headerName(line, lines, i, lang) {
  let m
  if (lang === 'python') {
    m = /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)/.exec(line)
    return m ? m[1] : null
  }
  if (lang === 'rust') {
    if (/^\s*\/\//.test(line)) return null
    m = /\bfn\s+([A-Za-z_]\w*)/.exec(line)
    return m ? m[1] : null
  }
  if (lang === 'go') {
    m = /^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)/.exec(line)
    return m ? m[1] : null
  }
  if (/^\s*(?:\/\/|\*)/.test(line)) return null
  m = /\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)/.exec(line)
  if (m) return m[1]
  m = /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]*)?=\s*(?:async\s*)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)/.exec(line)
  if (m) return m[1]
  m = /^\s*([A-Za-z_$][\w$]*)\s*:\s*(?:async\s*)?(?:function\b|\()/.exec(line)
  if (m) return m[1]
  m = /^\s*(?:(?:export|default|public|private|protected|static|async|override|readonly)\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^>(]*>)?\s*\(/.exec(line)
  if (m && isConfirmFnName(m[1])) {
    // a method definition ends in "{"; a plain call ends in ";" or ")"
    const { text } = joinStatement(lines, i, lang)
    if (/\{\s*$/.test(text.replace(/\/\/.*$/, ''))) return m[1]
  }
  return null
}

// Walks one function body. Returns the index of the last line it covered.
function scanScope(lines, h, lang, hits, budget) {
  const state = new Map()
  const pending = []
  const indent0 = indentOf(lines[h])
  let i = h
  let first = true
  while (i < lines.length && i - h < MAX_SCOPE_LINES && budget.left > 0) {
    const line = lines[i]
    const trimmed = line.trim()
    if (!first && trimmed) {
      const isComment = lang === 'python' ? trimmed.startsWith('#') : trimmed.startsWith('//')
      if (!isComment && indentOf(line) <= indent0) break
    }
    first = false
    if (!trimmed) {
      i++
      continue
    }
    const { text, endIdx } = joinStatement(lines, i, lang)
    budget.left--
    if (text) processStatement(text, i + 1, state, lang, hits, pending)
    i = endIdx + 1
  }
  for (const p of pending) if (!p.cancelled) hits.push(p.hit)
  return i - 1
}

/** content, lang -> [{line, text, names}]. One entry per statement that shows
 * a tool-parameter value without a sanitize call, inside a function whose
 * name says it shows a confirmation or approval. */
export function findParamSinks(content, lang) {
  if (!LANGS.has(lang)) return []
  const lines = content.split('\n')
  const hits = []
  const budget = { left: MAX_STATEMENTS }
  let coveredUntil = -1
  for (let h = 0; h < lines.length && budget.left > 0; h++) {
    if (h <= coveredUntil) continue
    if (lines[h].length > MAX_LINE) continue
    const name = headerName(lines[h], lines, h, lang)
    if (!name || !isConfirmFnName(name)) continue
    coveredUntil = scanScope(lines, h, lang, hits, budget)
  }
  const seen = new Set()
  return hits.filter((r) => (seen.has(r.line) ? false : (seen.add(r.line), true))).sort((a, b) => a.line - b.line)
}
