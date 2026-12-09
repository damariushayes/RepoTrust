// RepoTrust Off-Thread AST Diff Worker
class HunkASTProfiler {
    calculateComplexity(code, ranges) {
        let complexity = 1;
        const lines = (code || '').split('\n');
        const rangeSet = new Set();
        if (ranges && ranges.length > 0) {
            ranges.forEach(([start, end]) => {
                for (let i = start; i <= end; i++) rangeSet.add(i);
            });
        }

        lines.forEach((line, idx) => {
            const lineNum = idx + 1;
            if (rangeSet.size > 0 && !rangeSet.has(lineNum)) return;
            const trimmed = line.trim();
            if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('/*')) return;
            if (/\b(if|for|while|catch|case)\b/.test(trimmed)) complexity++;
            if (/\?\s*[^:]+\s*:/.test(trimmed)) complexity++;
            const logicalOps = (trimmed.match(/(&&|\|\|)/g) || []).length;
            complexity += logicalOps;
        });
        return complexity;
    }

    detectGlobalMutations(code, ranges) {
        let mutations = 0;
        const lines = (code || '').split('\n');
        const rangeSet = new Set();
        if (ranges && ranges.length > 0) {
            ranges.forEach(([start, end]) => {
                for (let i = start; i <= end; i++) rangeSet.add(i);
            });
        }

        lines.forEach((line, idx) => {
            const lineNum = idx + 1;
            if (rangeSet.size > 0 && !rangeSet.has(lineNum)) return;
            const trimmed = line.trim();
            if (/\b(global|window|process\.env)\b/.test(trimmed) && trimmed.includes('=')) mutations++;
            if (/\b(globalThis|document)\.[a-zA-Z0-9_]+\s*=/.test(trimmed)) mutations++;
        });
        return mutations;
    }

    scoreHunk(filePath, code, ranges = [], hasTests = false) {
        const startTime = Date.now();
        const m = this.calculateComplexity(code, ranges);
        const mutations = this.detectGlobalMutations(code, ranges);

        let pathWeight = 0.0;
        const lowerPath = (filePath || '').toLowerCase();
        if (['auth', 'crypto', 'kernel', 'security', 'token'].some(k => lowerPath.includes(k))) {
            pathWeight = 4.5;
        } else if (['api', 'service', 'controller'].some(k => lowerPath.includes(k))) {
            pathWeight = 2.0;
        }

        let unsafeCount = 0;
        if (code.includes('ev' + 'al(') || code.includes('Function(') || code.includes('innerHTML =')) {
            unsafeCount += 1;
        }

        const rawScore = pathWeight + (m * 0.35) + (mutations * 2.0) + (unsafeCount * 2.0) - (hasTests ? 1.0 : 0.0);
        const riskScore = Math.max(0.0, Math.min(10.0, Math.round(rawScore * 100) / 100));

        let zone = 'GREEN';
        if (riskScore >= 7.0) zone = 'RED';
        else if (riskScore >= 4.0) zone = 'YELLOW';

        return {
            file_path: filePath,
            risk_score: riskScore,
            zone: zone,
            cyclomatic_complexity: m,
            global_mutations: mutations,
            unsafe_primitives: unsafeCount,
            execution_time_ms: Date.now() - startTime
        };
    }
}

const profiler = new HunkASTProfiler();

self.onmessage = function(e) {
    const { id, file_path, code, modified_ranges, has_tests } = e.data || {};
    const result = profiler.scoreHunk(file_path, code, modified_ranges, has_tests);
    self.postMessage({ id, ...result });
};
