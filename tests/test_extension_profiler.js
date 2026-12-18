const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '..');

function loadAstWorkerProfiler() {
    const code = fs.readFileSync(path.join(root, 'extension', 'ast_worker.js'), 'utf8');
    const wrapped = `${code}\nglobalThis.__profiler = profiler;`;
    const sandbox = {
        self: { onmessage: null, postMessage: () => {} },
        Date,
        Set,
        Math,
    };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(wrapped, sandbox, { filename: 'ast_worker.js' });
    assert.ok(sandbox.__profiler && typeof sandbox.__profiler.scoreHunk === 'function', 'profiler not exposed');
    return sandbox.__profiler;
}

function tryExtractFunction(code, fnName) {
    const signature = `function ${fnName}(`;
    const start = code.indexOf(signature);
    if (start === -1) return null;

    const bodyStart = code.indexOf('{', start);
    if (bodyStart === -1) return null;

    let depth = 0;
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    let inRegex = false;
    let escaped = false;

    for (let i = bodyStart; i < code.length; i++) {
        const ch = code[i];
        if (escaped) { escaped = false; continue; }
        if (ch === '\\') { escaped = true; continue; }
        if (inSingle) { if (ch === "'") inSingle = false; continue; }
        if (inDouble) { if (ch === '"') inDouble = false; continue; }
        if (inTemplate) { if (ch === '`') inTemplate = false; continue; }
        if (inRegex) { if (ch === '/') inRegex = false; continue; }

        if (ch === "'") inSingle = true;
        else if (ch === '"') inDouble = true;
        else if (ch === '`') inTemplate = true;
        else if (ch === '{') depth++;
        else if (ch === '}') {
            depth--;
            if (depth === 0) {
                const fnSource = code.slice(start, i + 1);
                const sandbox = {};
                vm.runInNewContext(`${fnSource}\nthis.${fnName} = ${fnName};`, sandbox, {
                    filename: `content.js#${fnName}`,
                });
                return sandbox[fnName];
            }
        }
    }
    return null;
}

const contentCode = fs.readFileSync(path.join(root, 'extension', 'content.js'), 'utf8');
const parseUnifiedPatch = tryExtractFunction(contentCode, 'parseUnifiedPatch');
const profiler = loadAstWorkerProfiler();

if (typeof parseUnifiedPatch === 'function') {
    const patch = [
        'diff --git a/auth/session.py b/auth/session.py',
        '--- a/auth/session.py',
        '+++ b/auth/session.py',
        '@@ -10,2 +10,4 @@',
        ' ctx = 1',
        '+if token:',
        '+    valid = True',
        '@@ -30,1 +32,2 @@',
        '+process.env.SECRET = "x"',
    ].join('\n');

    const parsed = parseUnifiedPatch(patch, 'fallback.py');
    assert.equal(parsed.filePath, 'auth/session.py');
    assert.deepEqual(parsed.ranges, [[11, 12], [33, 33]]);
    assert.match(parsed.code, /process\.env\.SECRET = "x"/);
    console.log('parseUnifiedPatch check: OK');
} else {
    console.log('parseUnifiedPatch not found in extension/content.js (skipped)');
}

// 1. Worker hunk scoring on high-risk path + unsafe sink
const unsafeResult = profiler.scoreHunk(
    'auth/token_handler.js',
    'const fn = eval(input);\nwindow.auth = 1;\n',
    [[1, 2]],
    false
);
assert.equal(unsafeResult.zone, 'RED');
assert.ok(unsafeResult.risk_score >= 7.0);
assert.equal(unsafeResult.unsafe_primitives, 1);

// 2. Worker hunk scoring on low-risk code with tests
const safeResult = profiler.scoreHunk(
    'src/math_utils.js',
    'export const add = (a, b) => a + b;\n',
    [[1, 1]],
    true
);
assert.equal(safeResult.zone, 'GREEN');
assert.ok(safeResult.risk_score < 4.0);

console.log('Extension profiler checks: OK');
