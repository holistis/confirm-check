// false-alarms.test.mjs -- the param-sink rule must leave out values that are
// not shown to a human, and must keep reporting the ones that are. Every
// kind of false alarm has a fixture that stays quiet (and is counted), and a
// mutant of the same code that must be reported: the proof that the filter
// reacts to the one property it is meant to react to, and to nothing else.
// All fixtures are invented for these tests.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { execFileSync } from 'node:child_process'
import { findParamSinksDetailed, isConfirmFnName, isRuleName } from '../src/param-sinks.mjs'
import { isTestPath, scanRepo } from '../src/scan.mjs'
import { analyzeFile } from '../src/detector.mjs'

const BIN = new URL('../bin/confirm-check.mjs', import.meta.url).pathname.replace(/^\/([A-Za-z]):/, '$1:')
const lines = (...l) => l.join('\n') + '\n'
const run = (src, lang) => findParamSinksDetailed(src, lang)
const hitLines = (src, lang) => run(src, lang).hits.map((h) => h.line)

// ------------------------------------------------------------ kind 1: log and stderr diagnostics

const TS_DIAG = lines(
  'class Dialog {',
  '  async getConfirmationDetails(params) {',
  '    debugLogger.log(`asked about ${params.target}`)',
  '    writeStderrLine(`approval for ${params.target} requested`)',
  '    console.error(`cannot ask for ${params.target}`)',
  '    this.logger.info(`prompt for ${params.target}`)',
  "    return { type: 'info', title: 'Run it?', prompt: 'Please confirm' }",
  '  }',
  '}'
)

test('kind 1 (ts): log, stderr and logger calls in a decision function are left out and counted', () => {
  const r = run(TS_DIAG, 'js')
  assert.deepEqual(r.hits, [], 'zero measurement: the diagnostics alone report nothing')
  assert.equal(r.ignored.diagnostic, 4)
})

test('kind 1 (ts): the same call as a console.log is a print and is reported, one by one', () => {
  for (const [from, to] of [
    ['debugLogger.log(', 'console.log('],
    ['writeStderrLine(', 'process.stdout.write('],
    ['console.error(', 'console.log('],
    ['this.logger.info(', 'console.log('],
  ]) {
    const mutant = TS_DIAG.replace(from, to)
    assert.notEqual(mutant, TS_DIAG, `mutation ${from} must change the fixture`)
    assert.equal(run(mutant, 'js').hits.length, 1, `${from} -> ${to}`)
  }
})

test('kind 1 (ts): a stderr write inside a display function is the prompt and is reported', () => {
  const ui = lines('function showToolInfo(params) {', '  console.error(`Run ${params.command}?`)', '}')
  assert.deepEqual(hitLines(ui, 'js'), [2])
  const decide = ui.replace('showToolInfo', 'decideApproval')
  assert.deepEqual(hitLines(decide, 'js'), [], 'the same call in a decision function is a diagnostic')
})

test('kind 1 (python, rust): logging and tracing macros are diagnostics, print and eprintln are prompts', () => {
  const py = lines('def confirm_run(tool_params):', '    logger.debug(f"asked {tool_params}")', '    logging.info("run %s" % tool_params)')
  assert.deepEqual(run(py, 'python').hits, [])
  assert.equal(run(py, 'python').ignored.diagnostic, 2)
  assert.deepEqual(hitLines(py.replace('logger.debug', 'print'), 'python'), [2])
  const rs = lines('fn confirm_run(params: &Args) {', '    debug!("asked {:?}", params.target);', '}')
  assert.deepEqual(run(rs, 'rust').hits, [])
  assert.equal(run(rs, 'rust').ignored.diagnostic, 1)
  assert.deepEqual(hitLines(rs.replace('debug!', 'eprintln!'), 'rust'), [2])
})

// ------------------------------------------------------------ kind 2: lists of permission rules

const TS_RULES = lines(
  'class Tool {',
  '  getConfirmationDetails() {',
  '    const permissionRules = [`Run(${this.params.command})`]',
  '    return {',
  "      type: 'exec',",
  "      title: 'Run a command',",
  '      rules: [`Match(${this.params.pattern})`],',
  '      allowedScopes: [',
  '        `dir:${this.params.dir}`,',
  '      ],',
  '      permissionRules,',
  '    }',
  '  }',
  '}'
)

test('kind 2 (ts): arrays of permission rules are matched, not shown: left out and counted', () => {
  const r = run(TS_RULES, 'js')
  assert.deepEqual(r.hits, [], 'zero measurement')
  assert.equal(r.ignored.rules, 3)
})

test('kind 2 (ts): the same values under a display field name are reported, and a rule field next to a title stays quiet', () => {
  assert.deepEqual(hitLines(TS_RULES.replace('rules: [', 'message: ['), 'js'), [7], 'rules -> message')
  assert.deepEqual(hitLines(TS_RULES.replace('allowedScopes: [', 'description: ['), 'js'), [9], 'allowedScopes -> description')
  assert.deepEqual(hitLines(TS_RULES.replace('const permissionRules = [', 'const promptText = ['), 'js'), [], 'built but not shown: still quiet')
  const shown = TS_RULES.replace('const permissionRules = [`Run(${this.params.command})`]', 'const promptText = `Run ${this.params.command}`').replace('      permissionRules,', '      prompt: promptText,')
  assert.deepEqual(hitLines(shown, 'js'), [3], 'built into a text that is shown in the prompt field: reported at the build line')
})

test('kind 2 (python): a list that is named like rules is not a display, the same text printed is', () => {
  const py = lines('def confirm_run(tool_args):', '    allowed_patterns = [f"run:{tool_args[\'cmd\']}"]', '    deny_rules.append(f"no:{tool_args[\'cmd\']}")')
  assert.deepEqual(run(py, 'python').hits, [])
  assert.equal(run(py, 'python').ignored.rules, 2)
  const shown = lines('def confirm_run(tool_args):', '    shown = [f"run:{tool_args[\'cmd\']}"]', '    print(shown)')
  assert.deepEqual(hitLines(shown, 'python'), [2])
})

test('isRuleName: the last word decides', () => {
  for (const n of ['permissionRules', 'rules', 'allowed_patterns', 'scopes', 'denylist', 'rule']) assert.equal(isRuleName(n), true, n)
  for (const n of ['rulesText', 'prompt', 'title', 'ruleDescription', 'lines']) assert.equal(isRuleName(n), false, n)
})

// ------------------------------------------------------------ kind 3: tests and fixtures

test('isTestPath: words decide, not substrings', () => {
  for (const p of ['tests/a.py', '__tests__/a.ts', 'src/test-fixtures/a.mjs', 'src/a.test.ts', 'src/a.spec.js', 'test_a.py', 'a_test.go', 'src/mocks/a.py', 'crates/app-server-test-client/src/a.rs', 'e2e/a.ts', 'fixtures/a.py'])
    assert.equal(isTestPath(p), true, p)
  for (const p of ['src/latest/a.py', 'src/contest/a.py', 'src/attestation.ts', 'src/protest.go', 'lib/ui.py', 'src/speculative.ts'])
    assert.equal(isTestPath(p), false, p)
})

const PY_RAW = lines('def confirm_run(tool_params):', '    print(tool_params)')

function mkRepo(files) {
  const dir = path.join(os.tmpdir(), `confirm-check-fa-${process.pid}-${Date.now()}-${Math.floor(Math.random() * 1e6)}`)
  fs.rmSync(dir, { recursive: true, force: true })
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true })
    fs.writeFileSync(path.join(dir, rel), content)
  }
  return dir
}

test('kind 3: test and fixture files are skipped and counted, the same code in a product folder is scanned', () => {
  const quiet = mkRepo({
    'tests/a.py': PY_RAW,
    'test-fixtures/b.py': PY_RAW,
    'src/c.test.py': PY_RAW,
    'src/mocks/d.py': PY_RAW,
    'crates/app-test-client/e.py': PY_RAW,
  })
  const r = scanRepo(quiet, new Set(['py']))
  assert.equal(r.paramSinks.size, 0, 'zero measurement')
  assert.equal(r.filesScanned, 0)
  assert.equal(r.testFilesSkipped, 5)
  const mutant = mkRepo({ 'app/a.py': PY_RAW, 'src/latest/b.py': PY_RAW, 'src/contest/c.py': PY_RAW })
  const m = scanRepo(mutant, new Set(['py']))
  assert.equal(m.paramSinks.size, 3, 'folders with a similar spelling are not test folders')
  assert.equal(m.testFilesSkipped, 0)
})

test('kind 3: only the path inside the scanned folder counts', () => {
  const parent = mkRepo({ 'test/repo/src/ui.py': PY_RAW })
  const r = scanRepo(path.join(parent, 'test', 'repo'), new Set(['py']))
  assert.equal(r.paramSinks.size, 1, 'a repo that sits under a folder called test is still scanned')
  assert.equal(r.testFilesSkipped, 0)
})

// ------------------------------------------------------------ kind 4: escaped for another context, numbers, conditions

const TS_HTML = lines(
  'function renderToolHeader(params) {',
  "  let html = '<b>' + escapeHtml(params.title) + '</b>'",
  "  html += '<a href=\"?q=' + encodeURIComponent(params.query) + '\">link</a>'",
  '  console.log(html)',
  '}'
)

test('kind 4 (ts): a value escaped for another context in the same expression is clean', () => {
  assert.deepEqual(run(TS_HTML, 'js').hits, [], 'zero measurement')
  assert.deepEqual(hitLines(TS_HTML.replace('escapeHtml(params.title)', 'params.title'), 'js'), [2], 'html escape removed')
  assert.deepEqual(hitLines(TS_HTML.replace('encodeURIComponent(params.query)', 'params.query'), 'js'), [3], 'url escape removed')
})

test('kind 4 (ts): counts and booleans are numbers, not text', () => {
  const counts = lines(
    'function confirmTool(params) {',
    '  const n = params.content.split("\\n").length',
    "  console.log('lines: ' + n)",
    '  console.log(`files: ${params.files.length}`)',
    "  console.log('known: ' + params.names.has('x'))",
    '}'
  )
  assert.deepEqual(run(counts, 'js').hits, [], 'zero measurement')
  assert.deepEqual(hitLines(counts.replace('params.files.length', 'params.files'), 'js'), [4], 'the list itself is shown')
  const asText = counts.replace('const n = params.content.split("\\n").length', 'const label = params.content').replace("'lines: ' + n", "'lines: ' + label")
  assert.notEqual(asText, counts)
  assert.deepEqual(hitLines(asText, 'js'), [3], 'the same variable holding the text itself, under a name that is not a number name')
})

test('kind 4 (ts): a value that is only tested in a condition is not shown', () => {
  const cond = lines('function confirmTool(params) {', "  if (params.path) console.log('with a path')", "  const tag = params.mode ? 'a' : 'b'", '  console.log(tag)', '}')
  assert.deepEqual(run(cond, 'js').hits, [], 'zero measurement')
  assert.deepEqual(hitLines(cond.replace("console.log('with a path')", 'console.log(params.path)'), 'js'), [2], 'the same value printed')
})

test('kind 4 (python): len() and a count are numbers', () => {
  const py = lines('def confirm_run(tool_params):', '    print(f"{len(tool_params)} arguments, first {tool_params}")')
  assert.deepEqual(hitLines(py, 'python'), [2], 'the second value is the parameters themselves')
  assert.deepEqual(hitLines(py.replace(', first {tool_params}', ''), 'python'), [])
})

// ------------------------------------------------------------ a helper in the same file that sanitizes

const RS_HELPER = lines(
  'fn format_confirmation(name: &str, arguments: &Args) -> String {',
  '    render_json(arguments)',
  '        .lines()',
  '        .map(sanitize_line)',
  '        .collect::<Vec<_>>()',
  '        .join("\\n")',
  '}',
  '',
  'fn render_confirmation(name: &str, arguments: &Args) {',
  '    for line in format_confirmation(name, arguments).lines() {',
  '        eprintln!("    {}", style(line).dim());',
  '    }',
  '}'
)

test('a call to a helper in the same file that sanitizes (also as a callback) gives back clean text', () => {
  assert.deepEqual(run(RS_HELPER, 'rust').hits, [], 'zero measurement')
  const mutant = RS_HELPER.replace('        .map(sanitize_line)\n', '')
  assert.notEqual(mutant, RS_HELPER)
  assert.deepEqual(hitLines(mutant, 'rust'), [10], 'the helper no longer sanitizes: the styled line is reported')
})

test('a helper that sanitizes with a plain call works in Python too, and one that does not is not trusted', () => {
  const py = lines('def _clean(value):', '    return strip_ansi(str(value))', '', 'def confirm_run(tool_params):', '    print(_clean(tool_params))')
  assert.deepEqual(run(py, 'python').hits, [])
  assert.deepEqual(hitLines(py.replace('strip_ansi(str(value))', 'str(value)'), 'python'), [5])
})

// ------------------------------------------------------------ strong sinks stay

test('strong sinks: a display field of a confirmation object is reported, also as a shorthand or on the next line', () => {
  const details = lines(
    'function getConfirmationDetails(params) {',
    '  return {',
    '    type: "info",',
    '    title: `Fetch ${params.url}`,',
    '    prompt:',
    '      `Create task: ${params.subject}\\n\\n` +',
    '      truncate(params.description),',
    '  }',
    '}'
  )
  assert.deepEqual(hitLines(details, 'js'), [4, 6])
  const shorthand = lines('function getConfirmationDetails(params) {', '  const title = params.title', '  return { type: "info", title }', '}')
  assert.deepEqual(hitLines(shorthand, 'js'), [3])
})

test('strong sinks: only the last word of a field name says what it holds', () => {
  const f = (key) => lines('function getConfirmationDetails(params) {', `  return { ${key}: params.value }`, '}')
  for (const k of ['title', 'approvalText', 'inputPreview', 'warnings']) assert.equal(hitLines(f(k), 'js').length, 1, k)
  for (const k of ['promptId', 'exitReason', 'titleIsMachine', 'displayName', 'callId']) assert.equal(hitLines(f(k), 'js').length, 0, k)
})

test('strong sinks: a template handed to an unknown call is left out, handed to a show call it is reported', () => {
  const unknown = lines('function confirmTool(params) {', '  emitProgress(`Waiting for ${params.name}`)', '}')
  const r = run(unknown, 'js')
  assert.deepEqual(r.hits, [])
  assert.equal(r.ignored.unshown, 1)
  assert.deepEqual(hitLines(unknown.replace('emitProgress', 'showMessage'), 'js'), [2])
})

test('strong sinks: a string built into a list and shown by a field later is reported at the build line', () => {
  const content = lines(
    'function getConfirmationDetails(params) {',
    '  const lines = []',
    '  lines.push(`subject: ${params.subject}`)',
    "  return { type: 'info', prompt: lines.join('\\n') }",
    '}'
  )
  assert.deepEqual(hitLines(content, 'js'), [3])
  assert.deepEqual(hitLines(content.replace("prompt: lines.join('\\n')", 'prompt: stripAnsi(lines.join("\\n"))'), 'js'), [])
  assert.deepEqual(hitLines(content.replace("prompt: lines.join('\\n')", 'promptId: lines.length'), 'js'), [])
})

// ------------------------------------------------------------ the edges of each filter

test('kind 1: a named stderr writer is the prompt inside a display function and a diagnostic elsewhere; info and warn macros are diagnostics', () => {
  const ui = lines('function showToolInfo(params) {', '  writeStderrLine(`Run ${params.command}?`)', '}')
  assert.deepEqual(hitLines(ui, 'js'), [2])
  assert.deepEqual(hitLines(ui.replace('showToolInfo', 'decideApproval'), 'js'), [])
  for (const macro of ['info', 'warn', 'error']) {
    const rs = lines('fn confirm_run(params: &Args) {', `    ${macro}!("asked {:?}", params.target);`, '}')
    assert.deepEqual(run(rs, 'rust').hits, [], macro)
    assert.equal(run(rs, 'rust').ignored.diagnostic, 1, macro)
    assert.deepEqual(hitLines(rs.replace(`${macro}!`, 'println!'), 'rust'), [2], `${macro} -> println`)
  }
})

test('kind 2: a built value that goes into a field that is not a display is left out, in a display field it is reported', () => {
  const f = (field) =>
    lines('function getConfirmationDetails(params) {', '  const lines = []', '  lines.push(`subject: ${params.subject}`)', `  return { type: 'info', ${field}: lines.join('') }`, '}')
  assert.deepEqual(hitLines(f('sessionKey'), 'js'), [])
  assert.deepEqual(hitLines(f('prompt'), 'js'), [3])
})

test('kind 4: a counter that is bound from the parameters is a number', () => {
  const f = (name) => lines('function confirmTool(params) {', `  params.items.forEach((item, ${name}) => {`, `    console.log('item ' + ${name})`, '  })', '}')
  assert.deepEqual(run(f('i'), 'js').hits, [], 'zero measurement')
  assert.deepEqual(hitLines(f('label'), 'js'), [3], 'the same position under a name that is not a number name')
})

test('kind 4: a condition in front of a statement does not count as showing the value, the value in the body does', () => {
  const f = (body) => lines('function renderToolHeader(params) {', "  let html = '<div>'", `  if (params.path) html += ${body}`, '  console.log(html)', '}')
  assert.deepEqual(run(f("' <b>' + escapeHtml(params.path) + '</b>'"), 'js').hits, [], 'zero measurement')
  assert.deepEqual(hitLines(f("' <b>' + params.path + '</b>'"), 'js'), [3], 'the value itself is in the body')
})

test('kind 4: a condition in front of a return is tested, only the returned text counts', () => {
  const f = (returned) => lines('function confirmTool(params) {', `  if (params.mode) return ${returned}`, '}')
  assert.deepEqual(run(f("'mode: ' + label"), 'js').hits, [], 'zero measurement')
  assert.deepEqual(hitLines(f("'mode: ' + params.name"), 'js'), [2], 'the parameter is in the returned text')
})

test('a helper counts only when its body really calls a sanitizer, not when the word appears in a comment', () => {
  const py = (body) => lines('def _fmt(value):', `    ${body}`, '', 'def confirm_run(tool_params):', '    print(_fmt(tool_params))')
  assert.deepEqual(run(py('return strip_ansi(str(value))'), 'python').hits, [], 'zero measurement')
  assert.deepEqual(hitLines(py('return str(value)  # no sanitize here'), 'python'), [5])
})

test('kind 4: a call with "output" in its name is not a print, tool_output is', () => {
  const js = lines('function confirmTool(params) {', "  createHookOutput('Request', params.value)", '}')
  assert.deepEqual(run(js, 'js').hits, [])
  assert.deepEqual(hitLines(js.replace('createHookOutput', 'console.log'), 'js'), [2])
  const py = lines('def confirm_ask(self, tool_params):', '    self.tool_output(tool_params)')
  assert.deepEqual(hitLines(py, 'python'), [2])
})

test('function names: a state word (approved, confirmed) is not a confirmation screen, approve and confirmation are', () => {
  const f = (name) => lines(`fn ${name}(params: &Args) -> Response {`, '    Ok(Response { prompt: params.text })', '}')
  assert.deepEqual(run(f('prepare_approved_plan'), 'rust').hits, [], 'zero measurement')
  assert.deepEqual(hitLines(f('prepare_approval_plan'), 'rust'), [2], 'approval is a screen')
  assert.deepEqual(hitLines(f('confirm_plan'), 'rust'), [2])
  assert.equal(isConfirmFnName('confirmedCrash'), false)
  assert.equal(isConfirmFnName('get_user_confirmation'), true)
  assert.equal(isConfirmFnName('approveCall'), true)
})

test('strong sinks: a shorthand field is reported inside braces and on a line of its own', () => {
  const inline = lines('function getConfirmationDetails(params) {', '  const title = params.title', '  return { type: "info", title }', '}')
  assert.deepEqual(hitLines(inline, 'js'), [3])
  const own = lines('function getConfirmationDetails(params) {', '  const title = params.title', '  return {', '    type: "info",', '    title,', '  }', '}')
  assert.deepEqual(hitLines(own, 'js'), [5])
  assert.deepEqual(hitLines(own.replace('title,', 'titleId,').replace('const title ', 'const titleId '), 'js'), [])
})

test('strong sinks: a value that continues on the next line stays one statement', () => {
  const content = lines(
    'function getConfirmationDetails(params) {',
    '  const text =',
    '    `Run ${params.command}` +',
    '    " now"',
    '  return { type: "info", message: text }',
    '}'
  )
  assert.deepEqual(hitLines(content, 'js'), [3])
  assert.deepEqual(hitLines(content.replace('message: text', 'id: text'), 'js'), [])
})

// ------------------------------------------------------------ the report

test('CLI: the report says how much was left out and why, and still exits 1 for a real hit', () => {
  const dir = mkRepo({
    'src/ui.ts': TS_DIAG + TS_RULES.replace('class Tool', 'class Tool2'),
    'src/ui2.py': PY_RAW,
    'tests/ui.py': PY_RAW,
  })
  let err
  try {
    execFileSync(process.execPath, [BIN, dir], { encoding: 'utf8' })
  } catch (e) {
    err = e
  }
  assert.ok(err)
  assert.equal(err.status, 1)
  assert.match(err.stdout, /Left out on purpose: 4 log or stderr diagnostic call\(s\), 3 permission rule list\(s\), 0 built string\(s\) that are never shown, 1 test or fixture file\(s\)\./)
  assert.match(err.stdout, /\[param-sink\] .*ui2\.py/)
  assert.equal(/\[param-sink\] .*ui\.ts/.test(err.stdout), false)
})

test('analyzeFile exposes the counts of what the parameter rule left out', () => {
  const r = analyzeFile(TS_DIAG, 'ts')
  assert.deepEqual(r.paramSinks, [])
  assert.equal(r.paramIgnored.diagnostic, 4)
})
