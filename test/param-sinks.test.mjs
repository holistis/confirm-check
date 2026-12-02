// param-sinks.test.mjs -- the "param-sink" rule: tool PARAMETERS shown to a
// human inside a confirmation function without a sanitize call.
// All fixtures here are synthetic: invented for these tests.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { execFileSync } from 'node:child_process'
import { findParamSinks, findParamSinksDetailed, isConfirmFnName, isParamName, isSanitizerName, maskStrings } from '../src/param-sinks.mjs'
import { analyzeFile } from '../src/detector.mjs'
import { scanRepo } from '../src/scan.mjs'

const BIN = new URL('../bin/confirm-check.mjs', import.meta.url).pathname.replace(/^\/([A-Za-z]):/, '$1:')
const lines = (...l) => l.join('\n') + '\n'
const hitLines = (content, lang) => findParamSinks(content, lang).map((h) => h.line)

// ---------------------------------------------------------------- Python

const PY_RAW = String.raw`
class ApprovalPanel:
    def confirm_tool_call(self, tool_name, tool_params):
        for key, value in tool_params.items():
            print(f"  {key} = {value}")
        return input("ok? ")
`

const PY_SANITIZED = String.raw`
class ApprovalPanel:
    def confirm_tool_call(self, tool_name, tool_params):
        for key, value in tool_params.items():
            print(f"  {strip_ansi(key)}: {strip_ansi(value)}")
        return input("ok? ")
`

test('python: a loop over the parameters printed raw in a confirm function is flagged', () => {
  const hits = findParamSinks(PY_RAW, 'python')
  assert.equal(hits.length, 1)
  assert.equal(hits[0].line, 5)
  assert.deepEqual(hits[0].names.sort(), ['key', 'value'])
  assert.match(hits[0].text, /print\(f"  \{key\} = \{value\}"\)/)
})

test('python: the same code with a sanitize call on key and value is not flagged', () => {
  assert.deepEqual(findParamSinks(PY_SANITIZED, 'python'), [])
})

test('python: sanitizing only one of key and value still flags the other', () => {
  const half = PY_SANITIZED.replace('{strip_ansi(value)}', '{value}')
  const hits = findParamSinks(half, 'python')
  assert.equal(hits.length, 1)
  assert.deepEqual(hits[0].names, ['value'])
})

test('python: a sanitized copy made on an earlier line counts as sanitized', () => {
  const content = String.raw`
def approve_call(tool_params):
    for k, v in tool_params.items():
        safe_k = sanitize_text(k)
        safe_v = sanitize_text(v)
        print(f"{safe_k} = {safe_v}")
`
  assert.deepEqual(findParamSinks(content, 'python'), [])
  const raw = content.replace('sanitize_text(k)', 'k').replace('sanitize_text(v)', 'v')
  assert.deepEqual(hitLines(raw, 'python'), [6])
})

test('python: rich markup template built with list.append is flagged, and clean with escape(strip_control)', () => {
  const raw = String.raw`
def display_tool_info(tool_name, tool_params):
    rows = []
    for k, v in tool_params.items():
        rows.append(f"[bold]{k}[/bold] = {v}")
    console.print(Panel("\n".join(rows)))
`
  assert.deepEqual(hitLines(raw, 'python'), [5])
  const clean = String.raw`
def display_tool_info(tool_name, tool_params):
    rows = []
    for k, v in tool_params.items():
        key = escape(remove_control_chars(k))
        val = escape(remove_control_chars(v))
        rows.append(f"[bold]{key}[/bold] = {val}")
    console.print(Panel("\n".join(rows)))
`
  assert.deepEqual(findParamSinks(clean, 'python'), [])
})

test('python: description flagged by the old rule, parameters sanitized -> only the description is reported', () => {
  const content = String.raw`
class Ui:
    def show_tool_info(self, name, description, tool_params):
        print(description)
        for k, v in tool_params.items():
            print(f"{sanitize_terminal_line(k)}: {sanitize_terminal_line(v)}")
`
  const r = analyzeFile(content, 'py')
  assert.deepEqual(r.paramSinks, [])
  assert.equal(r.standaloneRisks.length, 0, 'show_tool_info is not in the old rule function list, so it stays quiet here')
  const old = analyzeFile(content.replace('show_tool_info', 'confirm_tool_info'), 'py')
  assert.deepEqual(old.paramSinks, [])
  assert.deepEqual(old.standaloneRisks.map((x) => x.line), [4])
})

test('python: both tiers in one file are reported separately and a line is never in both', () => {
  const content = String.raw`
def confirm_call(description, tool_params):
    print(description)
    print(f"{description} {tool_params}")
    print(tool_params)
`
  const r = analyzeFile(content, 'py')
  assert.deepEqual(r.paramSinks.map((x) => x.line), [4, 5])
  assert.deepEqual(r.standaloneRisks.map((x) => x.line), [3])
})

test('python: a function that is not confirm-named is not scanned', () => {
  const content = String.raw`
def log_stats(tool_params):
    for k, v in tool_params.items():
        print(f"{k}: {v}")
`
  assert.deepEqual(findParamSinks(content, 'python'), [])
})

test('python: the scope of a function ends where the next function starts', () => {
  const content = String.raw`
def confirm_call(tool_params):
    print("fine")

def later(tool_params):
    print(tool_params)
`
  assert.deepEqual(findParamSinks(content, 'python'), [])
})

test('python: strip() and re.escape() are not sanitizers, a hit stays a hit', () => {
  const strip = String.raw`
def confirm_call(args):
    for k, v in args.items():
        print(f"{k.strip()}: {v.strip()}")
`
  assert.deepEqual(hitLines(strip, 'python'), [4])
  const rx = String.raw`
def confirm_call(args):
    for k, v in args.items():
        print(f"{re.escape(k)}: {re.escape(v)}")
`
  assert.deepEqual(hitLines(rx, 'python'), [4])
})

test('python: words inside strings, comments and docstrings are not variables', () => {
  const content = String.raw`
def confirm_call(tool_params):
    """
    Shows the tool_params and prints args.
    print(tool_params)
    """
    # print(tool_params) later
    print("Arguments:")
    print('params', len(tool_params))
    print("size: " + str(len(tool_params)))
`
  assert.deepEqual(findParamSinks(content, 'python'), [])
})

test('python: a value kept in a variable and printed later is followed one step at a time', () => {
  const content = String.raw`
def confirm_call(args):
    text = str(args)
    shown = text
    print(shown)
`
  assert.deepEqual(hitLines(content, 'python'), [5])
  assert.deepEqual(hitLines(content.replace('str(args)', 'sanitize(str(args))'), 'python'), [])
})

test('python: format, percent and concatenation are templates too', () => {
  assert.deepEqual(hitLines('def confirm_a(args):\n    s = "{}".format(args)\n    print(s)\n', 'python'), [2])
  assert.deepEqual(hitLines('def confirm_a(args):\n    s = "%s" % args\n    print(s)\n', 'python'), [2])
  assert.deepEqual(hitLines('def confirm_a(args):\n    s = "a " + args\n    print(s)\n', 'python'), [2])
  assert.deepEqual(hitLines('def confirm_a(args):\n    print("{}".format(args))\n', 'python'), [2])
  assert.deepEqual(hitLines('def confirm_a(args):\n    s = args\n    print(s)\n', 'python'), [3], 'a plain alias is followed to the print')
  assert.deepEqual(hitLines('def confirm_a(args):\n    s = args\n', 'python'), [], 'a plain alias that is never shown is not a sink')
})

test('python: a built string that is never shown is not reported, and is counted', () => {
  const content = 'def confirm_a(args):\n    s = "{}".format(args)\n    return len(s)\n'
  const r = findParamSinksDetailed(content, 'python')
  assert.deepEqual(r.hits, [])
  assert.equal(r.ignored.unshown, 1)
})

test('python: a multi-line print reports the line of the call and a generator expression is flagged', () => {
  const content = String.raw`
def confirm_call(args):
    print(
        "  ",
        args,
    )
    print("\n".join(f"{k}={v}" for k, v in args.items()))
`
  assert.deepEqual(hitLines(content, 'python'), [3, 7])
})

test('python: logging and raise are not renders', () => {
  const content = String.raw`
def confirm_call(tool_params):
    logger.debug(f"params {tool_params}")
    raise ValueError(f"bad {tool_params}")
`
  assert.deepEqual(findParamSinks(content, 'python'), [])
})

test('python: self.tool_params and **kwargs style names are recognized', () => {
  assert.deepEqual(hitLines('class A:\n    def confirm(self):\n        print(self.tool_params)\n', 'python'), [3])
  assert.deepEqual(hitLines('def confirm_it(**kwargs):\n    print(kwargs)\n', 'python'), [2])
})

test('python: a count or a condition on the parameters is not a display of them', () => {
  const content = String.raw`
def confirm_call(params):
    print(len(params))
    print("none" if not params else "some")
    print("n=", len(params))
`
  assert.deepEqual(findParamSinks(content, 'python'), [])
})

test('python: a template built into a variable is final unless that variable is sanitized before it is shown', () => {
  const built = String.raw`
async def request_approval(tool_name, args):
    preview = f"{tool_name}({str(args)[:120]})"
    print(preview)
`
  assert.deepEqual(hitLines(built, 'python'), [3], 'the build line is reported')
  const later = built.replace('    print(preview)', '    safe = escape_control_chars(preview)\n    print(safe)')
  assert.deepEqual(findParamSinks(later, 'python'), [], 'sanitized after the build and before the print')
  const other = built.replace('    print(preview)', '    safe = escape_control_chars(tool_name)\n    print(preview)')
  assert.deepEqual(hitLines(other, 'python'), [3], 'sanitizing a different variable does not cancel the hit')
})

test('python: rows collected with append are cleared by one sanitize call over the joined text', () => {
  const rows = String.raw`
def display_tool_info(tool_params):
    rows = []
    for k, v in tool_params.items():
        rows.append(f"{k}: {v}")
    print("\n".join(rows))
`
  assert.deepEqual(hitLines(rows, 'python'), [5])
  const joined = rows.replace(String.raw`    print("\n".join(rows))`, String.raw`    print(strip_ansi("\n".join(rows)))`)
  assert.deepEqual(findParamSinks(joined, 'python'), [])
})

test('python: a hash or digest of the parameters is not shown', () => {
  const content = String.raw`
def _approval_key(tool_name, args):
    content = str(sorted(args.items()))
    digest = hashlib.sha256(content.encode()).hexdigest()[:32]
    return f"{tool_name}:{digest}"
`
  assert.deepEqual(findParamSinks(content, 'python'), [])
  assert.deepEqual(hitLines(content.replace('hashlib.sha256(content.encode()).hexdigest()[:32]', 'content[:32]'), 'python'), [5])
})

// ---------------------------------------------------------------- JavaScript and TypeScript

test('js: a template literal over Object.entries in a confirm function is flagged, and clean with stripAnsi', () => {
  const raw = lines(
    'function confirmTool(toolParams) {',
    '  for (const [k, v] of Object.entries(toolParams)) {',
    '    console.log(`${k}: ${v}`)',
    '  }',
    '}'
  )
  assert.deepEqual(hitLines(raw, 'js'), [3])
  const clean = raw.replace('${k}: ${v}', '${stripAnsi(k)}: ${stripAnsi(String(v))}')
  assert.deepEqual(findParamSinks(clean, 'js'), [])
})

test('js: arrow function, forEach callback and string concatenation', () => {
  const content = lines(
    'const showToolInfo = (params) => {',
    '  Object.keys(params).forEach((key) => {',
    '    console.log(key + ": " + params[key])',
    '  })',
    '}'
  )
  assert.deepEqual(hitLines(content, 'js'), [3])
})

test('js: a class method definition is a scope, a call of the same name is not, other methods are skipped', () => {
  const content = lines(
    'class Ui {',
    '  async confirmCall(toolArgs: Record<string, unknown>): Promise<boolean> {',
    '    process.stdout.write(JSON.stringify(toolArgs) + "\\n")',
    '    return true',
    '  }',
    '  other(toolArgs) {',
    '    console.log(toolArgs)',
    '  }',
    '}',
    'function run(x) {',
    '  confirmCall(x);',
    '  console.log(params)',
    '}'
  )
  assert.deepEqual(hitLines(content, 'js'), [3])
})

const TSX_RAW = lines(
  'function ToolConfirmation({ params }) {',
  '  return (',
  '    <Box>',
  '      <Text bold>Arguments:</Text>',
  '      {Object.entries(params).map(([k, v]) => (',
  '        <Text key={k}>{k}: {String(v)}</Text>',
  '      ))}',
  '    </Box>',
  '  )',
  '}'
)

test('tsx: parameters rendered as JSX children are flagged on the child line', () => {
  assert.deepEqual(hitLines(TSX_RAW, 'tsx'), [6])
})

test('tsx: the same JSX with stripAnsi around key and value is clean', () => {
  const clean = TSX_RAW.replace('{k}: {String(v)}', '{stripAnsi(k)}: {stripAnsi(String(v))}')
  assert.deepEqual(findParamSinks(clean, 'tsx'), [])
})

test('tsx: a label, a condition and a prop are not displays of the parameters', () => {
  const content = lines(
    'function ToolConfirmation({ params }) {',
    '  return (',
    '    <Box>',
    '      {params && <Text>Arguments:</Text>}',
    '      <ToolView params={params} />',
    '    </Box>',
    '  )',
    '}'
  )
  assert.deepEqual(findParamSinks(content, 'tsx'), [])
})

// ---------------------------------------------------------------- Go

test('go: a range loop with Printf is flagged, a receiver method with sanitized values is clean', () => {
  const raw = lines(
    'func confirmToolCall(params map[string]any) {',
    '\tfor k, v := range params {',
    '\t\tfmt.Printf("%s: %v\\n", k, v)',
    '\t}',
    '}'
  )
  assert.deepEqual(hitLines(raw, 'go'), [3])
  const clean = lines(
    'func (u *UI) ShowToolInfo(args map[string]string) {',
    '\tfor k, v := range args {',
    '\t\tfmt.Printf("%s: %s\\n", sanitize(k), sanitize(v))',
    '\t}',
    '}'
  )
  assert.deepEqual(findParamSinks(clean, 'go'), [])
  assert.deepEqual(hitLines(clean.replace('sanitize(k)', 'k'), 'go'), [3])
})

test('go: Sprintf into a builder is flagged', () => {
  const content = lines(
    'func (u *UI) ShowToolInfo(args map[string]string) string {',
    '\tvar b strings.Builder',
    '\tfor k, v := range args {',
    '\t\tb.WriteString(fmt.Sprintf("%s=%s ", k, v))',
    '\t}',
    '\treturn b.String()',
    '}'
  )
  assert.deepEqual(hitLines(content, 'go'), [4])
})

// ---------------------------------------------------------------- Rust

test('rust: println with positional and inline arguments, and a closure with format!', () => {
  const positional = lines(
    'fn display_tool_info(params: &HashMap<String, String>) {',
    '    for (k, v) in params {',
    '        println!("{}: {}", k, v);',
    '    }',
    '}'
  )
  assert.deepEqual(hitLines(positional, 'rust'), [3])
  assert.deepEqual(hitLines(positional.replace('"{}: {}", k, v', '"{k}: {v}"'), 'rust'), [3], 'inline capture')
  const closure = lines(
    'fn display_tool_info(args: &Value) -> String {',
    '    args.as_object().unwrap().iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(", ")',
    '}'
  )
  assert.deepEqual(hitLines(closure, 'rust'), [2])
})

test('rust: sanitized values are clean, and a lifetime or char literal does not confuse the scan', () => {
  const clean = lines(
    "fn display_tool_info<'a>(params: &'a HashMap<String, String>) {",
    "    let sep = ':';",
    '    for (k, v) in params.iter() {',
    '        println!("{}{} {}", sanitize_terminal_line(k), sep, sanitize_terminal_line(v));',
    '    }',
    '}'
  )
  assert.deepEqual(findParamSinks(clean, 'rust'), [])
  assert.deepEqual(hitLines(clean.replace('sanitize_terminal_line(v)', 'v'), 'rust'), [4])
})

// ---------------------------------------------------------------- mutation proof

// Each pair is [language, a fixture that is clean because of its sanitize calls]. The proof starts with a green
// zero measurement (the clean fixture reports nothing), then plants a fault and requires the rule to react:
//   remove   - every sanitize call is replaced by its argument
//   partial  - only the last sanitize call is replaced
//   rename   - the sanitize call is swapped for strip(), which is not a sanitizer
//   scope    - the function name no longer says "confirm", so nothing is scanned
const SANITIZE_CALL = /\b(?:strip_ansi|sanitize|sanitize_terminal_line|stripAnsi|escape)\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g
const MUTATION_FIXTURES = [
  ['python', 'confirm_tool_call', String.raw`
def confirm_tool_call(tool_params):
    for k, v in tool_params.items():
        print(f"{strip_ansi(k)}: {strip_ansi(v)}")
`],
  ['js', 'confirmTool', lines(
    'function confirmTool(toolParams) {',
    '  for (const [k, v] of Object.entries(toolParams)) {',
    '    console.log(`${stripAnsi(k)}: ${stripAnsi(String(v))}`)',
    '  }',
    '}'
  )],
  ['tsx', 'ToolConfirmation', lines(
    'function ToolConfirmation({ params }) {',
    '  return (',
    '    <Box>',
    '      {Object.entries(params).map(([k, v]) => (',
    '        <Text key={k}>{stripAnsi(k)}: {stripAnsi(String(v))}</Text>',
    '      ))}',
    '    </Box>',
    '  )',
    '}'
  )],
  ['go', 'confirmToolCall', lines(
    'func confirmToolCall(params map[string]any) {',
    '\tfor k, v := range params {',
    '\t\tfmt.Printf("%s: %v\\n", sanitize(k), sanitize(v))',
    '\t}',
    '}'
  )],
  ['rust', 'display_tool_info', lines(
    'fn display_tool_info(params: &HashMap<String, String>) {',
    '    for (k, v) in params {',
    '        println!("{}: {}", sanitize_terminal_line(k), sanitize_terminal_line(v));',
    '    }',
    '}'
  )],
]

for (const [lang, fnName, clean] of MUTATION_FIXTURES) {
  test(`mutation (${lang}): the clean fixture is green, then every planted fault is caught`, () => {
    assert.deepEqual(findParamSinks(clean, lang), [], 'zero measurement: the clean fixture must report nothing')

    const calls = [...clean.matchAll(SANITIZE_CALL)]
    assert.ok(calls.length >= 1, 'the fixture must contain a sanitize call to remove')

    const removed = clean.replace(SANITIZE_CALL, '$1')
    assert.ok(findParamSinks(removed, lang).length >= 1, 'remove: all sanitize calls gone must be flagged')

    const last = calls[calls.length - 1]
    const partial = clean.slice(0, last.index) + last[1] + clean.slice(last.index + last[0].length)
    assert.ok(findParamSinks(partial, lang).length >= 1, 'partial: one unsanitized value must be flagged')

    const renamed = clean.replace(SANITIZE_CALL, (_m, arg) => `${arg}.strip()`)
    assert.ok(findParamSinks(renamed, lang).length >= 1, 'rename: strip() is not a sanitizer, must be flagged')

    const moved = removed.split(fnName).join('render_status')
    assert.deepEqual(findParamSinks(moved, lang), [], 'scope: a function that is not confirm-named is not scanned')
  })
}

test('mutation: the removed-sanitize fixture is flagged by the CLI with exit code 1, the clean one with exit code 0', () => {
  const dir = mkTmp('mutation-cli')
  fs.writeFileSync(path.join(dir, 'ui.py'), MUTATION_FIXTURES[0][2])
  const out = execFileSync(process.execPath, [BIN, dir], { encoding: 'utf8' })
  assert.match(out, /No risk found/)
  fs.writeFileSync(path.join(dir, 'ui.py'), MUTATION_FIXTURES[0][2].replace(SANITIZE_CALL, '$1'))
  let err
  try {
    execFileSync(process.execPath, [BIN, dir], { encoding: 'utf8' })
  } catch (e) {
    err = e
  }
  assert.ok(err, 'a planted parameter sink must exit non-zero')
  assert.equal(err.status, 1)
})

// ---------------------------------------------------------------- helpers and names

test('isConfirmFnName: the display and approval names match, system-prompt builders do not', () => {
  for (const n of ['confirm', 'get_user_confirmation', 'approveCall', 'display_tool_info', 'show_tool', 'renderToolCall', 'tool_info', 'prompt', 'prompt_user', 'ToolConfirmation', 'askUser', 'elicit_input'])
    assert.equal(isConfirmFnName(n), true, n)
  for (const n of ['build_system_prompt', 'system_prompt', 'render_status', 'log_stats', 'format_result', 'check_permissions'])
    assert.equal(isConfirmFnName(n), false, n)
})

test('isParamName: snake_case and camelCase forms of the same name', () => {
  for (const n of ['params', 'tool_params', 'toolParams', 'args', 'arguments', 'kwargs', 'tool_input', 'toolInput', 'tool_args', 'input_data', 'inputData', 'parameters'])
    assert.equal(isParamName(n), true, n)
  for (const n of ['name', 'message', 'param', 'key', 'value', 'tool_name'])
    assert.equal(isParamName(n), false, n)
})

test('isSanitizerName: terminal-cleaning names count, whitespace strip and regex escape do not', () => {
  for (const n of ['sanitize_terminal_line', 'strip_ansi', 'stripAnsi', '_strip_control_characters', 'remove_control_chars', 'scrub_text', 'escape', 'escape_markup', 'stripVTControlCharacters'])
    assert.equal(isSanitizerName(n, n), true, n)
  assert.equal(isSanitizerName('strip', 'v.strip'), false)
  assert.equal(isSanitizerName('escape', 're.escape'), false)
  assert.equal(isSanitizerName('unescape', 'html.unescape'), false)
  assert.equal(isSanitizerName('dumps', 'json.dumps'), false)
})

test('maskStrings: string content is blanked, interpolated code stays and is flagged', () => {
  const py = maskStrings('print(f"Arguments: {k}")', 'python')
  assert.equal(py.text.includes('Arguments'), false)
  assert.equal(py.text.includes('k'), true)
  assert.equal(py.flag[py.text.indexOf('k')], 1)
  const js = maskStrings('x = `a ${b} c`', 'js')
  assert.equal(js.text.includes(' c'), false)
  assert.equal(js.flag[js.text.indexOf('b')], 1)
  assert.equal(maskStrings('x = 1 # params', 'python').text.includes('params'), false)
})

// ---------------------------------------------------------------- scan and CLI

function mkTmp(name) {
  const dir = path.join(os.tmpdir(), `confirm-check-param-${name}-${process.pid}-${Date.now()}`)
  fs.rmSync(dir, { recursive: true, force: true })
  fs.mkdirSync(dir, { recursive: true })
  return dir
}

const BOTH_TIERS = String.raw`
def confirm_call(description, tool_params):
    print(description)
    for k, v in tool_params.items():
        print(f"{k}: {v}")
`

test('scanRepo: a lone file reports parameter sinks in paramSinks and the description in standalone', () => {
  const dir = mkTmp('scan')
  fs.writeFileSync(path.join(dir, 'ui.py'), BOTH_TIERS)
  const r = scanRepo(dir, new Set(['py']))
  assert.equal(r.paramSinks.size, 1)
  assert.equal(r.standalone.size, 1)
  assert.deepEqual([...r.paramSinks.values()][0].map((x) => x.line), [5])
  assert.deepEqual([...r.standalone.values()][0].map((x) => x.line), [3])
})

test('CLI: parameters are listed first, with both tier labels, and the exit code is 1', () => {
  const dir = mkTmp('cli-tiers')
  fs.writeFileSync(path.join(dir, 'ui.py'), BOTH_TIERS)
  let err
  try {
    execFileSync(process.execPath, [BIN, dir], { encoding: 'utf8' })
  } catch (e) {
    err = e
  }
  assert.ok(err)
  assert.equal(err.status, 1)
  const a = err.stdout.indexOf('LLM-controlled (tool parameters)')
  const b = err.stdout.indexOf('developer-controlled (tool name or description)')
  assert.ok(a >= 0 && b >= 0 && a < b, 'LLM-controlled section must come before the developer-controlled one')
  assert.match(err.stdout, /\[param-sink\]/)
  assert.match(err.stdout, /\[standalone\]/)
  assert.match(err.stdout, /prompt injection/)
  assert.match(err.stdout, /candidate list, not a confirmed finding/)
})

test('CLI: description-only finding still exits 1 and shows only the developer-controlled label', () => {
  const dir = mkTmp('cli-desc')
  fs.writeFileSync(
    path.join(dir, 'ui.py'),
    String.raw`
def confirm_call(description, tool_params):
    print(description)
    for k, v in tool_params.items():
        print(f"{strip_ansi(k)}: {strip_ansi(v)}")
`
  )
  let err
  try {
    execFileSync(process.execPath, [BIN, dir], { encoding: 'utf8' })
  } catch (e) {
    err = e
  }
  assert.ok(err)
  assert.equal(err.status, 1)
  assert.equal(err.stdout.includes('LLM-controlled (tool parameters)'), false)
  assert.match(err.stdout, /developer-controlled \(tool name or description\)/)
})

// ---------------------------------------------------------------- hostile input

test('hostile input: the rule stays fast and never throws on pathological files', () => {
  const hdr = 'def confirm_x(tool_params):\n'
  const cases = [
    ['python', hdr + '    print(\n'.repeat(2000)],
    ['python', hdr + ('    x = ' + 'a.'.repeat(990) + 'b\n').repeat(300)],
    ['python', hdr + '    print(' + 'f"{'.repeat(300) + 'x' + '}"'.repeat(300) + ')\n'],
    ['python', hdr + '    print(' + 'x'.repeat(2_000_000) + ')\n'],
    ['python', 'def confirm_a():\n    pass\n'.repeat(30000)],
    ['python', hdr + '    s = """\n' + '    text\n'.repeat(5000)],
    ['tsx', 'function ConfirmView(params) {\n  return (\n' + '<A>'.repeat(600) + '{params}\n' + '</A>'.repeat(600) + '\n  )\n}\n'],
    ['tsx', 'function ConfirmView(params) {\n  return (\n' + '{'.repeat(1500) + '\n  )\n}\n'],
    ['js', 'function confirmX(params) {\n' + ('console.log(`${'.repeat(100) + '\n').repeat(300)],
    ['rust', "fn confirm_x(params: &str) {\n" + "    let x: &'a str = '\"'; println!(\"{}\", params);\n".repeat(5000) + '}\n'],
    ['go', 'func confirmX(params string) {\n' + '`'.repeat(1500) + '\nx\n'.repeat(3000)],
  ]
  const start = Date.now()
  for (const [lang, src] of cases) assert.doesNotThrow(() => findParamSinks(src, lang))
  const ms = Date.now() - start
  assert.ok(ms < 5000, `expected well under 5s for all pathological inputs, took ${ms}ms`)
})

test('hostile input: a file with tens of thousands of confirm functions reports every one of them', () => {
  const src = 'def confirm_x(tool_params):\n    print(tool_params)\n'.repeat(30000)
  const start = Date.now()
  const hits = findParamSinks(src, 'python')
  assert.equal(hits.length, 30000, 'a large file must not be cut off silently')
  assert.ok(Date.now() - start < 5000)
})

test('unknown language and empty input return an empty list', () => {
  assert.deepEqual(findParamSinks('', 'python'), [])
  assert.deepEqual(findParamSinks('print(params)', null), [])
  assert.deepEqual(findParamSinks('print(params)', 'cobol'), [])
})
