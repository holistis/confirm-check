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
  // "approved" and "confirmed" name a state (prepare_approved_plan, confirmedCrash), not a confirmation screen
  const n = name.replace(/_/g, '').toLowerCase().replace(/approved|confirmed/g, '')
  return n === 'prompt' || FN_NAME_WORDS.test(n)
}

// A call whose NAME says it cleans terminal text. Matched on the last
// segment of the call, anywhere in the name, so _strip_control_characters,
// stripAnsi, markup.escape and sanitize_terminal_line all count.
// Not counted on purpose: a bare strip() (whitespace only), re.escape
// (regex escaping), unescape (the opposite), json.dumps / JSON.stringify /
// repr (escape some control characters, not all of them).
// Escaping for another context (html, a URL) is counted too: it also removes
// the control characters, and a value that is escaped for a web page is not
// what the terminal shows.
const SANITIZER_NAME = /saniti[sz]|strip_?ansi|strip_?control|strip_?vt|remove_?control|escape|scrub|strip_bash_lc|encode_?uri|url_?encode|url_?quote|quote_plus|percent_?encode|htmlspecialchars/i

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
// Plain numbers: a counter or a size is not text from the model. A member
// chain that ends in one of these members (args.items.length, x.has(y)) gives
// a number or a boolean, not the value itself.
const NUMERIC_NAMES = new Set(['n', 'i', 'j', 'idx', 'index', 'count', 'total', 'num', 'length', 'len', 'size', 'nth', 'pos', 'offset'])
const COUNT_MEMBERS = new Set(['length', 'size', 'count', 'len', 'isEmpty', 'is_empty', 'has', 'includes', 'startsWith', 'endsWith', 'some', 'every', 'contains', 'exists'])
const LOG_MACROS = new Set(['debug', 'info', 'warn', 'error', 'trace'])
const DEF_WORDS = new Set(['def', 'fn', 'function', 'func', 'class'])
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
    this.jsxChild = 0
    this.depth = 0
    this.open = false // a multi-line string was still open at the end
  }

  // flag 1: inside an f-string, template literal or Rust "{name}".
  // flag 2: inside a JSX child expression.
  reveal(i) {
    this.out[i] = this.s[i]
    if (this.interp > 0) this.flag[i] = this.jsxChild > 0 ? 2 : 1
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
  scanInterp(j, jsxChild = false) {
    this.interp++
    if (jsxChild) this.jsxChild++
    const end = this.scanCode(j, 'brace')
    if (jsxChild) this.jsxChild--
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
        j = this.scanInterp(j + 1, true)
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
    if (first >= 0 && src[first] === '{') start = m.scanInterp(first + 1, true)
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

// `helpers`: names of functions in the same file that sanitize inside. A call
// to one of them gives back sanitized text.
function coveredRanges(text, toks, onlySanitizers = false, helpers = null) {
  const ranges = []
  for (const t of toks) {
    if (t.callOpen < 0 || t.next === '!') continue
    const san = isSanitizerName(t.name, t.chain) || (helpers !== null && helpers.has(t.name))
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

const isTaintedName = (name, state) => {
  if (NUMERIC_NAMES.has(name.toLowerCase())) return false
  return state.has(name) ? state.get(name) : isParamName(name)
}

// The member chain that starts at `from` (".a.b(c)[d]?.e"): where it ends,
// the last member name and how many steps it has.
function memberChain(text, from) {
  let i = from
  let last = ''
  let steps = 0
  while (i < text.length && steps < 40) {
    while (i < text.length && isWs(text[i])) i++
    if (text[i] === '[') {
      const e = text.indexOf(']', i)
      if (e < 0) break
      i = e + 1
    } else if (text[i] === '.' || (text[i] === '?' && text[i + 1] === '.')) {
      i += text[i] === '?' ? 2 : 1
      while (i < text.length && isWs(text[i])) i++
      const m = /^[A-Za-z_$][\w$]*/.exec(text.slice(i, i + 80))
      if (!m) break
      last = m[0]
      i += m[0].length
      while (i < text.length && isWs(text[i])) i++
      if (text[i] === '(') i = matchParen(text, i) + 1
    } else break
    steps++
  }
  return { end: i, last, steps }
}

function taintedOccurrences(text, toks, covered, state, from) {
  const out = []
  for (const t of toks) {
    if (t.idx < from) continue
    if (t.callOpen >= 0) continue // a function or method name, not data
    if (t.next === '=' && t.next2 !== '=' && t.next2 !== '>') continue // keyword argument or assignment target
    if (!isTaintedName(t.name, state)) continue
    if (NEUTRAL_AFTER.test(text.slice(t.end, t.end + 24))) continue
    if (inRanges(t.idx, covered)) continue
    const chain = memberChain(text, t.end)
    if (chain.steps > 0 && COUNT_MEMBERS.has(chain.last)) continue // a count or a boolean, not the text
    if (CONDITION_AFTER.test(text.slice(chain.end, chain.end + 24))) continue // tested, not shown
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

// ---------- sinks and destinations ----------

// Where does a tainted value go? A value is only worth a report when a human
// sees it, so the destination decides:
//   output   print, echo, console.log, println!, write ...            strong
//   display  a call named show/display/render/prompt/ask/... that is
//            handed a built string                                     strong
//   key      a display field of an object: title, prompt, message ... strong
//   jsx      a JSX child                                               strong
//   return   a built string that is returned                           strong
//   pending  built into a variable or a list; strong only if that
//            variable is shown later in the same function
//   diag     a log call or a stderr diagnostic: not a prompt           ignored
//   rule     a list of permission rules: matched, not displayed        ignored
//   unknown  handed to something that is not recognized as a display   ignored
// Ignored statements are counted, so a scan can say how many it left out.

const CONTAINER_ADD = new Set(['append', 'extend', 'add', 'push', 'push_str', 'insert', 'write_str', 'WriteString', 'Append'])

// Fields of a confirmation object that the user reads. "reason" and
// "display" are left out on purpose: they often hold a code or an internal
// name (exit_reason, display_name).
const DISPLAY_WORDS = new Set([
  'title', 'prompt', 'message', 'msg', 'description', 'desc', 'body', 'text', 'label', 'detail', 'details', 'header', 'heading',
  'subtitle', 'summary', 'question', 'hint', 'preview', 'markdown', 'html', 'caption', 'warning', 'warnings', 'tooltip', 'headline',
])
const RULE_WORDS = new Set([
  'rule', 'rules', 'scope', 'scopes', 'allow', 'allowed', 'deny', 'denied', 'allowlist', 'denylist', 'whitelist', 'blacklist',
  'pattern', 'patterns', 'matcher', 'matchers', 'glob', 'globs', 'policy', 'policies', 'selector', 'selectors', 'grant', 'grants', 'acl',
])
const DISPLAY_CALL_WORDS = new Set([
  'show', 'display', 'render', 'prompt', 'ask', 'alert', 'notify', 'dialog', 'toast', 'banner', 'say', 'input', 'confirm', 'approve', 'present',
])
const LOG_WORDS = new Set(['log', 'logger', 'logging', 'debug', 'trace', 'telemetry', 'syslog'])
const OUTPUT_WORDS = new Set(['print', 'println', 'printf', 'eprint', 'eprintln', 'fprint', 'fprintf', 'fprintln', 'write', 'writeln', 'echo'])
const OUTPUT_QUALIFIERS = new Set(['tool', 'console', 'terminal', 'screen', 'stdout', 'user', 'pretty', 'line', 'text'])
const UI_FN_WORDS = new Set(['display', 'show', 'render', 'print', 'prompt', 'ask', 'elicit', 'draw', 'present', 'banner'])
const STRONG = new Set(['output', 'display', 'key', 'jsx', 'return'])

// "toolParams" -> ["tool", "params"], "write_stderr_line" -> ["write", "stderr", "line"]
function wordsOf(name) {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
}

// permissionRules, allowedPatterns, scopes: lists that are matched, not shown.
export function isRuleName(name) {
  const w = wordsOf(name)
  return w.length > 0 && RULE_WORDS.has(w[w.length - 1])
}

function isUiFnName(name) {
  return wordsOf(name).some((w) => UI_FN_WORDS.has(w))
}

// diag, output, display, format, container or other.
// Inside a function that is itself a display function (show, render, print,
// prompt ...), a write to stderr is the prompt. Elsewhere it is a diagnostic.
function classifyCall(t, ui, headerTok) {
  if (t === headerTok || DEF_WORDS.has(t.prevName)) return 'other' // a function definition, not a call
  const nameWords = wordsOf(t.name)
  const recv = t.chain.length > t.name.length ? t.chain.slice(0, t.chain.length - t.name.length - 1) : ''
  const recvWords = wordsOf(recv)
  if (t.afterDot && CONTAINER_ADD.has(t.name)) return 'container'
  if (t.prevTok && t.prevTok.name === 'console') {
    if (t.name === 'log') return 'output'
    if (t.name === 'debug' || t.name === 'trace') return 'diag'
    if (t.name === 'error' || t.name === 'warn' || t.name === 'info') return ui ? 'output' : 'diag'
  }
  if (t.next === '!' && LOG_MACROS.has(t.name)) return 'diag'
  if (nameWords.some((w) => LOG_WORDS.has(w)) || recvWords.some((w) => LOG_WORDS.has(w))) return 'diag'
  if (nameWords.includes('stderr') || recvWords.includes('stderr')) return ui ? 'output' : 'diag'
  if (/^_*(?:sprint\w*|format|errorf|format_args)$/i.test(t.name)) return 'format'
  if (t.next === '!' && t.name === 'queue') return 'output'
  if (nameWords.some((w) => OUTPUT_WORDS.has(w)) && !nameWords.includes('file')) return 'output'
  // "output" alone is too common (createHookOutput); tool_output and console_output are prompts
  if (nameWords.includes('output') && nameWords.some((w) => OUTPUT_QUALIFIERS.has(w))) return 'output'
  if (nameWords.some((w) => DISPLAY_CALL_WORDS.has(w))) return 'display'
  return 'other'
}

// The brackets that surround a position, innermost first: calls (with their
// token), object literals (with the field name the position belongs to),
// arrays and plain parentheses.
function enclosers(text, idx, end, byOpen) {
  const out = []
  let depth = 0
  let segStart = -1
  for (let i = idx - 1; i >= 0 && out.length < 30; i--) {
    const c = text[i]
    if (c === ')' || c === ']' || c === '}') {
      depth++
    } else if (c === '(' || c === '[' || c === '{') {
      if (depth > 0) {
        depth--
        continue
      }
      if (c === '(') {
        const t = byOpen.get(i)
        out.push(t ? { type: 'call', t } : { type: 'paren' })
      } else if (c === '[') {
        out.push({ type: 'arr' })
      } else {
        const start = segStart >= 0 ? segStart : i + 1
        const seg = text.slice(start, idx)
        const m = /^\s*([A-Za-z_$][\w$]*)\s*:(?!:)/.exec(seg)
        let key = m ? m[1] : null
        // shorthand field: { title, message }
        if (!key && seg.trim() === '' && /^\s*[,}]/.test(text.slice(end, end + 8))) key = text.slice(idx, end)
        out.push({ type: 'obj', key })
      }
      segStart = -1
    } else if (c === ',' && depth === 0 && segStart < 0) {
      segStart = i + 1
    }
  }
  // A property on a line of its own ("title: `...`,") has no "{" in this
  // statement. Its field name stands at the start of the statement.
  if (depth === 0) {
    const seg = text.slice(segStart >= 0 ? segStart : 0, idx)
    const m = /^\s*([A-Za-z_$][\w$]*)\s*:(?!:)/.exec(seg)
    let key = m ? m[1] : null
    if (!key && seg.trim() === '' && /^\s*[,}]/.test(text.slice(end, end + 8))) key = text.slice(idx, end)
    if (key) out.push({ type: 'obj', key })
  }
  return out
}

// ctx: {text, flag, byOpen, ui, isReturn, asg}. `templ` says the value has
// already been put into a string (f-string, template literal, concatenation).
function destinationOf(ctx, o, templ0, ownerUse) {
  if (ctx.flag[o.idx] === 2) return { kind: 'jsx', at: o.idx, templ: true }
  let templ = templ0
  let key = false
  let otherField = false
  for (const lv of enclosers(ctx.text, o.idx, o.end, ctx.byOpen)) {
    if (lv.type === 'call') {
      const cls = classifyCall(lv.t, ctx.ui, ctx.headerTok)
      if (cls === 'diag') return { kind: 'diag', templ }
      if (cls === 'output') return { kind: 'output', at: lv.t.idx, templ }
      if (cls === 'display') {
        if (templ || ownerUse) return { kind: 'display', at: lv.t.idx, templ }
        continue
      }
      if (cls === 'format') templ = true
      else if (cls === 'container') {
        const owner = lv.t.prevTok ? lv.t.prevTok.name : null
        if (owner && isRuleName(owner)) return { kind: 'rule', templ }
        return { kind: templ ? 'pending' : 'alias', owner, at: o.idx, templ }
      }
    } else if (lv.type === 'obj' && lv.key) {
      const w = wordsOf(lv.key)
      // the last word names the thing: approvalText is text, promptId is an id
      if (RULE_WORDS.has(w[w.length - 1])) return { kind: 'rule', templ }
      if (DISPLAY_WORDS.has(w[w.length - 1])) key = true
      else otherField = true
    }
  }
  if (key) return { kind: 'key', at: o.idx, templ }
  if (otherField) return { kind: 'unknown', templ } // a field that is not a display: not the returned text itself
  if (ctx.isReturn) return templ || ownerUse ? { kind: 'return', at: o.idx, templ } : { kind: 'none', templ }
  if (ctx.asg && !ctx.asg.subscript && o.idx >= ctx.asg.rhsStart) {
    const owner = ctx.asg.names[0]
    if (!templ) return { kind: 'alias', names: ctx.asg.names, at: o.idx, templ }
    if (isRuleName(owner)) return { kind: 'rule', templ }
    return { kind: 'pending', owner, at: o.idx, templ }
  }
  return { kind: 'unknown', templ }
}

// Where the statement itself starts after a one-line "if (x)", "else" or
// "while (x)" in front of it. 0 when there is none.
function controlPrefixEnd(text) {
  const m = /^\s*(?:\}\s*)?(?:else\s+)?(?:(?:if|while|for)\s*\()?/.exec(text)
  if (!m || m[0].trim() === '' || m[0].trim() === '}') return 0
  if (m[0].endsWith('(')) return matchParen(text, m[0].length - 1) + 1
  return m[0].length // a bare "else"
}

// A condition such as if (x) or while (x) is tested, not shown.
function conditionRanges(text, lang) {
  const out = []
  const re = /\b(?:if|while|switch|elif)\b\s*\(/g
  let m
  while ((m = re.exec(text))) {
    const open = m.index + m[0].length - 1
    out.push([open, matchParen(text, open)])
  }
  if (lang === 'python') {
    const py = /^\s*(?:elif|if|while)\b/.exec(text)
    if (py) {
      let depth = 0
      for (let i = py[0].length; i < text.length; i++) {
        const c = text[i]
        if ('([{'.includes(c)) depth++
        else if (')]}'.includes(c)) depth--
        else if (c === ':' && depth === 0) {
          out.push([py[0].length, i])
          break
        }
      }
    }
  }
  return out
}

function isNonRenderStatement(text, toks) {
  const t = text.trim()
  if (/^(?:raise|throw|assert)\b/.test(t)) return true
  return false
}

// What a later statement does with the variables that earlier statements
// built a string into: show them (confirm the hit) or clean them (cancel it).
function resolvePending(S, toks, ctx, sanRanges, covered) {
  for (const p of S.pending) {
    if (p.confirmed || p.cancelled) continue
    for (const t of toks) {
      if (t.callOpen >= 0 || !p.owners.has(t.name)) continue
      if (t.next === '=' && toks[0] === t) continue // the assignment target itself
      if (inRanges(t.idx, sanRanges)) {
        p.cancelled = true
        break
      }
      if (inRanges(t.idx, covered)) continue // only measured (len, hash), not shown
      const chain = memberChain(ctx.text, t.end)
      if (chain.steps > 0 && COUNT_MEMBERS.has(chain.last)) continue // lines.length: a number
      const d = destinationOf(ctx, t, true, true)
      if (STRONG.has(d.kind)) {
        p.confirmed = true
        break
      }
      if (d.kind === 'pending' && d.owner) p.owners.add(d.owner)
    }
  }
}

function processStatement(stmt, lineNo, S) {
  const { lang, state } = S
  const { text, flag } = maskStrings(stmt, lang)
  const toks = tokenize(text)
  if (!toks.length) return
  const covered = coveredRanges(text, toks, false, S.helpers)
  const consumed = applyBindings(text, toks, covered, state, lang)
  for (const r of conditionRanges(text, lang)) consumed.push(r)
  const sanRanges = coveredRanges(text, toks, true, S.helpers)
  const cp = controlPrefixEnd(text)
  const asg0 = /^\s*(?:async\s+)?for\b/.test(text) ? null : parseAssignment(text.slice(cp))
  const asg = asg0 ? { ...asg0, rhsStart: asg0.rhsStart + cp } : null // "if (x) html += ..." is an assignment
  const trimmed = text.trim()
  const isReturn =
    /^(?:return|yield)\b/.test(text.slice(cp).trim()) ||
    (lang === 'rust' && !asg && !/[;{},]$/.test(trimmed) && !/^[.}]/.test(trimmed) && !/^(?:let|for|if|while|match|else|use|fn|pub|impl|struct|enum|mod|const|static)\b/.test(trimmed))
  const byOpen = new Map()
  for (const t of toks) if (t.callOpen >= 0) byOpen.set(t.callOpen, t)
  // a method definition such as "async confirmCall(args) {" is not a call
  const first = toks[0]
  const headerTok = (lang === 'js' || lang === 'tsx') && first.callOpen >= 0 && !NOT_A_FUNCTION.has(first.name) && /\{$/.test(trimmed) ? first : null
  const ctx = { text, flag, byOpen, ui: S.ui, isReturn, asg, headerTok }
  if (isNonRenderStatement(text, toks)) return
  if (S.pending.length) resolvePending(S, toks, ctx, sanRanges, covered)

  const from = asg ? asg.rhsStart : 0
  const occs = taintedOccurrences(text, toks, covered, state, from).filter((t) => !inRanges(t.idx, consumed))
  if (!occs.length) {
    if (asg && !asg.augmented && !asg.subscript) for (const n of asg.names) state.set(n, false)
    return
  }
  const strTempl = /["'`]\s*%\s*[(\w]/.test(text) || /["'`]\s*\+(?!=)|\+\s*[A-Za-z]{0,2}["'`]/.test(text)
  const results = occs.map((o) => ({ o, d: destinationOf(ctx, o, flag[o.idx] === 1 || strTempl, false) }))

  const strong = results.filter((r) => STRONG.has(r.d.kind))
  if (strong.length) {
    const at = Math.min(...strong.map((r) => r.d.at))
    S.hits.push(makeHit(stmt, lineNo, at, [...new Set(strong.map((r) => r.o.name))]))
    return // reported at the first sink; the value is not followed any further
  }
  const pend = results.filter((r) => r.d.kind === 'pending')
  if (pend.length) {
    const at = Math.min(...pend.map((r) => r.d.at))
    const owner = pend[0].d.owner
    if (owner) S.pending.push({ hit: makeHit(stmt, lineNo, at, [...new Set(pend.map((r) => r.o.name))]), owners: new Set([owner]), confirmed: false, cancelled: false })
    return
  }
  let aliased = false
  for (const r of results) {
    if (r.d.kind !== 'alias') continue
    aliased = true
    if (r.d.names) for (const n of r.d.names) state.set(n, true)
    if (r.d.owner) state.set(r.d.owner, true)
  }
  if (aliased) return
  // nothing shown, nothing carried on: count what was left out
  if (results.some((r) => r.d.kind === 'diag')) S.ignored.diagnostic++
  else if (results.some((r) => r.d.kind === 'rule')) S.ignored.rules++
  else if (results.some((r) => r.d.kind === 'unknown' && r.d.templ)) S.ignored.unshown++
}

function makeHit(stmt, lineNo, at, names) {
  let offset = 0
  for (let k = 0; k < at; k++) if (stmt.charCodeAt(k) === 10) offset++
  const physical = stmt.split('\n')
  const shown = physical.length === 1 ? stmt.trim() : offset === 0 ? stmt.replace(/\s+/g, ' ').trim() : physical[offset].trim()
  return { line: lineNo + offset, text: shown.length > 160 ? shown.slice(0, 157) + '...' : shown, names }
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

// A statement that ends in an operator ("prompt:", "a +", "x =") or whose
// next line starts with one ("? b", ".map(", "+ c") goes on in the next line.
// Python continues through brackets only.
function continues(maskedText, nextLine, lang) {
  if (lang === 'python') return false
  const tail = maskedText.trimEnd()
  if (/^\s*(?:case\b|default\b|else\b)/.test(tail)) return false
  if (/(?::|[+=?]|\|\||&&|\?\?|=>)$/.test(tail) && !/(?:::|\+\+|--)$/.test(tail)) return true
  return /^\s*(?:[?:+]|\|\||&&|\?\?|\.(?!\.))/.test(nextLine) && !/^\s*\/\//.test(nextLine)
}

// One logical statement: the line plus continuation lines while a bracket or
// a multi-line string is still open.
function joinStatement(lines, i, lang) {
  let text = lines[i]
  if (text.length > MAX_LINE) return { text: '', endIdx: i }
  let endIdx = i
  for (;;) {
    const m = maskStrings(text, lang)
    if (endIdx - i >= MAX_JOIN || endIdx + 1 >= lines.length) break
    // a line that ends in "{" opens a block (a callback body): the next line is a new statement
    if (lang !== 'python' && !m.open && /\{\s*$/.test(m.text)) break
    const nextLine = lines[endIdx + 1]
    if (bracketDepth(m.text) <= 0 && !m.open && !continues(m.text, nextLine, lang)) break
    if (nextLine.length > MAX_LINE || text.length + nextLine.length > MAX_STMT) break
    text += '\n' + nextLine
    endIdx++
  }
  return { text, endIdx }
}

const NOT_A_FUNCTION = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'function', 'else', 'do', 'try', 'new', 'await', 'typeof', 'delete', 'super', 'void', 'throw'])

// Name of the function defined on this line, or null. With `any` set, every
// function counts; otherwise a JavaScript method only counts when its name
// says it shows a confirmation (checking the others costs a statement join).
function headerName(line, lines, i, lang, any = false) {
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
  if (m && !NOT_A_FUNCTION.has(m[1]) && (any || isConfirmFnName(m[1]))) {
    // a method definition ends in "{"; a plain call ends in ";" or ")"
    const { text } = joinStatement(lines, i, lang)
    if (/\{\s*$/.test(text.replace(/\/\/.*$/, ''))) return m[1]
  }
  return null
}

// Last line of the function that starts at h, by indentation, capped.
function bodyEnd(lines, h, lang) {
  const indent0 = indentOf(lines[h])
  let i = h + 1
  while (i < lines.length && i - h < MAX_SCOPE_LINES) {
    const trimmed = lines[i].trim()
    if (trimmed) {
      const isComment = lang === 'python' ? trimmed.startsWith('#') : trimmed.startsWith('//')
      if (!isComment && indentOf(lines[i]) <= indent0) break
    }
    i++
  }
  return i - 1
}

// Names of functions in this file whose body contains a sanitize call, or
// passes a sanitize function as a callback (.map(sanitize_line)). The result
// of calling such a helper is treated as sanitized.
function collectSanitizingHelpers(lines, lang) {
  const helpers = new Set()
  let budget = 200000
  for (let h = 0; h < lines.length && budget > 0; h++) {
    if (lines[h].length > MAX_LINE) continue
    const name = headerName(lines[h], lines, h, lang, true)
    if (!name) continue
    const end = bodyEnd(lines, h, lang)
    for (let i = h; i <= end && budget > 0; i++, budget--) {
      const l = lines[i]
      if (l.length > MAX_LINE || !SANITIZER_NAME.test(l)) continue
      const toks = tokenize(maskStrings(l, lang).text)
      const hit = toks.some((t) => {
        if (!isSanitizerName(t.name, t.chain)) return false
        if (t.callOpen >= 0) return true
        return /[(,]\s*$/.test(l.slice(0, t.idx)) && /^\s*[),]/.test(l.slice(t.end)) // passed as a callback
      })
      if (hit) {
        helpers.add(name)
        break
      }
    }
  }
  return helpers
}

// Walks one function body. Returns the index of the last line it covered.
function scanScope(lines, h, lang, S, budget) {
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
    if (text) processStatement(text, i + 1, S)
    i = endIdx + 1
  }
  for (const p of S.pending) {
    if (p.confirmed && !p.cancelled) S.hits.push(p.hit)
    else if (!p.cancelled) S.ignored.unshown++
  }
  return i - 1
}

/** content, lang -> {hits: [{line, text, names}], ignored: {diagnostic, rules,
 * unshown}}. A hit is a statement that shows a tool-parameter value without a
 * sanitize call, inside a function whose name says it shows a confirmation
 * or approval. `ignored` counts statements that carried a parameter but were
 * left out on purpose (a log call, a list of permission rules, a built string
 * that is never shown). */
export function findParamSinksDetailed(content, lang) {
  const ignored = { diagnostic: 0, rules: 0, unshown: 0 }
  if (!LANGS.has(lang)) return { hits: [], ignored }
  const lines = content.split('\n')
  const hits = []
  const budget = { left: MAX_STATEMENTS }
  let helpers = null
  let coveredUntil = -1
  for (let h = 0; h < lines.length && budget.left > 0; h++) {
    if (h <= coveredUntil) continue
    if (lines[h].length > MAX_LINE) continue
    const name = headerName(lines[h], lines, h, lang)
    if (!name || !isConfirmFnName(name)) continue
    if (!helpers) helpers = collectSanitizingHelpers(lines, lang)
    const S = { lang, state: new Map(), pending: [], hits, ignored, helpers, ui: isUiFnName(name) }
    coveredUntil = scanScope(lines, h, lang, S, budget)
  }
  const seen = new Set()
  const unique = hits.filter((r) => (seen.has(r.line) ? false : (seen.add(r.line), true))).sort((a, b) => a.line - b.line)
  return { hits: unique, ignored }
}

/** content, lang -> [{line, text, names}]. See findParamSinksDetailed. */
export function findParamSinks(content, lang) {
  return findParamSinksDetailed(content, lang).hits
}
