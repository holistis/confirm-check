// scan.mjs -- walks a repo and runs the asymmetry detector at three layers,
// from highest to lowest confidence: within one file, across files in the
// same directory, and across NEIGHBORING directories (same parent). The
// third layer matters: in a real case (github/cli), pkg/cmd/pr/view/view.go
// never sanitizes pr.Title/pr.Body, but pkg/cmd/pr/diff/diff.go -- a
// NEIGHBOR directory, not the same one -- does use a sanitize mechanism.
// They only share a grandparent directory (pr/).
import fs from 'node:fs'
import path from 'node:path'
import { analyzeDirectory, analyzeFile } from './detector.mjs'

const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'vendor', 'lib', 'target', 'out', '.next'])
// A path is a test or fixture path when one of its words says so. The path is
// split into words at every character that is not a letter or a digit, so
// "__tests__", "test-fixtures", "app-server-test-client", "foo.spec.ts",
// "test_foo.py" and "mocks" all match, while "latest", "contest" and
// "attestation" do not. Only the path INSIDE the scanned folder counts, so a
// repo that sits under a folder called "test" is still scanned.
const TEST_WORDS = new Set(['test', 'tests', 'spec', 'specs', 'fixture', 'fixtures', 'mock', 'mocks', 'testdata', 'e2e', 'testing', 'testutil', 'testutils'])
export function isTestPath(relPath) {
  for (const part of relPath.split(/[\\/]+/)) {
    for (const w of part.toLowerCase().split(/[^a-z0-9]+/)) if (TEST_WORDS.has(w)) return true
  }
  return false
}
const IGNORE_FILENAME = /\.min\.(js|mjs)$|[.-]bundle\.(js|mjs)$/i
export const DEFAULT_EXT = new Set(['tsx', 'jsx', 'rs', 'py', 'go', 'ts', 'js', 'mjs', 'cjs'])

function looksBundled(content) {
  const lines = content.split('\n')
  if (lines.length < 3) return false
  return content.length / lines.length > 300
}

function* allFiles(dir, extFilter, stats, root) {
  let entries
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true })
  } catch {
    // The top-level call only reaches here if the directory became
    // unreadable between scanRepo's own statSync check and this call (a
    // race) or a permission change -- scanRepo validates the top path
    // exists and is a directory before ever calling this. A deeper call
    // reaching here is a subdirectory that turned unreadable mid-walk
    // (e.g. permission denied). Either way: counted, not silently dropped.
    stats.skipped++
    return
  }
  for (const e of entries) {
    if (IGNORE_DIRS.has(e.name)) continue
    // Never follow a symlink, file or directory: Node's Dirent type for a
    // symlink is platform-dependent (whether isDirectory()/isFile() reads
    // the link or its target varies), so relying on that implicitly to
    // avoid a symlink loop (a repo with a directory symlinked to itself or
    // an ancestor) isn't something this code can prove safe across
    // platforms. Skipping every symlink outright removes the ambiguity.
    if (e.isSymbolicLink()) continue
    const full = path.join(dir, e.name)
    if (e.isDirectory()) {
      yield* allFiles(full, extFilter, stats, root)
    } else if (e.isFile()) {
      const ext = path.extname(e.name).slice(1).toLowerCase()
      if (!extFilter.has(ext) || IGNORE_FILENAME.test(e.name)) continue
      if (isTestPath(path.relative(root, full))) {
        stats.testFiles++ // counted, not silently dropped
        continue
      }
      yield { path: full, ext }
    }
  }
}

function addIgnored(total, one) {
  if (!one) return
  total.diagnostic += one.diagnostic
  total.rules += one.rules
  total.unshown += one.unshown
}

function groupBy(files, depthFn) {
  const groups = new Map()
  for (const f of files) {
    const key = depthFn(f.path)
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(f)
  }
  return groups
}

/** repoPath: string, extFilter?: Set<string> ->
 *  {withinFile: Map, crossLayer: [{name, hits}], standalone: Map,
 *   paramSinks: Map, filesScanned: number, skippedFiles: number}
 *  standalone is the developer-controlled tier (names, descriptions, other
 *  text-like variables); paramSinks is the LLM-controlled tier (tool
 *  parameters shown to a human without a sanitize call).
 *  Throws if repoPath does not exist or is not a directory -- the caller
 *  (bin/confirm-check.mjs) must not let that collapse into the same "0
 *  files, no risk found" message a real clean scan produces: a mistyped
 *  path and an honest clean scan need to be distinguishable, or a security
 *  tool's silence reads as "safe" when it never actually looked. */
export function scanRepo(repoPath, extFilter = DEFAULT_EXT) {
  let stat
  try {
    stat = fs.statSync(repoPath)
  } catch {
    throw new Error(`Path not found: ${repoPath}`)
  }
  if (!stat.isDirectory()) {
    throw new Error(`Path is not a directory: ${repoPath}`)
  }

  const stats = { skipped: 0, testFiles: 0 }
  const paramIgnored = { diagnostic: 0, rules: 0, unshown: 0 }
  const all = []
  for (const f of allFiles(repoPath, extFilter, stats, repoPath)) {
    let content
    try {
      content = fs.readFileSync(f.path, 'utf8')
    } catch {
      // Permission-denied (or a file removed mid-walk) on an individual
      // file: counted as skipped, not silently dropped -- see
      // skippedFiles below and its use in bin/confirm-check.mjs.
      stats.skipped++
      continue
    }
    if (looksBundled(content)) continue
    all.push({ ...f, content })
  }

  const layers = [
    { name: 'within-directory', depthFn: (p) => path.dirname(p) },
    { name: 'neighboring directories (same parent)', depthFn: (p) => path.dirname(path.dirname(p)) },
  ]

  const withinFile = new Map()
  const crossLayer = []
  const standalone = new Map()
  const paramSinks = new Map()
  const analyzedForStandalone = new Set()
  for (const { name, depthFn } of layers) {
    const hits = []
    for (const [, files] of groupBy(all, depthFn)) {
      if (files.length < 2) continue
      const { perFile, crossFileAsymmetry } = analyzeDirectory(files)
      for (const r of perFile) {
        if (r.asymmetry) withinFile.set(r.path, r)
        if (r.standaloneRisks?.length) standalone.set(r.path, r.standaloneRisks)
        if (r.paramSinks?.length) paramSinks.set(r.path, r.paramSinks)
        if (!analyzedForStandalone.has(r.path)) addIgnored(paramIgnored, r.paramIgnored) // a file is in several layers: count it once
        analyzedForStandalone.add(r.path)
      }
      for (const p of crossFileAsymmetry) {
        const r = perFile.find((x) => x.path === p)
        if (!r.asymmetry && !withinFile.has(p)) hits.push(r)
      }
    }
    if (hits.length) crossLayer.push({ name, hits })
  }

  // A lone file in a directory (groupBy above skips groups of size 1)
  // still deserves a standalone-risk check -- those rules need no sibling.
  for (const f of all) {
    if (analyzedForStandalone.has(f.path)) continue
    const { standaloneRisks, paramSinks: sinks, paramIgnored: ign } = analyzeFile(f.content, f.ext)
    if (standaloneRisks.length) standalone.set(f.path, standaloneRisks)
    if (sinks.length) paramSinks.set(f.path, sinks)
    addIgnored(paramIgnored, ign)
  }

  return {
    withinFile,
    crossLayer,
    standalone,
    paramSinks,
    paramIgnored,
    filesScanned: all.length,
    skippedFiles: stats.skipped,
    testFilesSkipped: stats.testFiles,
  }
}
