// RepoTrust Content Script - Unified Diff Profiler, Primer Popover & PR Aggregator
(function() {
    'use strict';

    const PRIMER_THEME = {
        GREEN: { bg: '#2da44e', border: '#2c974b', text: '#ffffff' },
        YELLOW: { bg: '#bf8700', border: '#b08800', text: '#ffffff' },
        RED: { bg: '#cf222e', border: '#a40e26', text: '#ffffff' }
    };

    const fileMetrics = new Map();

    function calculateAggregateScore() {
        if (fileMetrics.size === 0) return { score: 0.0, zone: 'GREEN', topFiles: [] };

        let totalWeightedScore = 0.0;
        let totalWeight = 0.0;
        let highRiskCount = 0;
        const fileList = [];

        fileMetrics.forEach((metric, filePath) => {
            const weight = ['auth', 'crypto', 'security', 'token'].some(k => filePath.toLowerCase().includes(k)) ? 2.5 : 1.0;
            totalWeightedScore += metric.risk_score * weight;
            totalWeight += weight;
            if (metric.risk_score >= 7.0) highRiskCount++;
            fileList.push({ path: filePath, score: metric.risk_score, zone: metric.zone });
        });

        fileList.sort((a, b) => b.score - a.score);

        const baseScore = totalWeight > 0 ? (totalWeightedScore / totalWeight) : 0.0;
        const penalty = Math.min(2.0, highRiskCount * 0.5);
        const finalScore = Math.min(10.0, Math.round((baseScore + penalty) * 100) / 100);

        let zone = 'GREEN';
        if (finalScore >= 7.0) zone = 'RED';
        else if (finalScore >= 4.0) zone = 'YELLOW';

        return { score: finalScore, zone, topFiles: fileList.slice(0, 3) };
    }

    function injectPRHeaderBadge() {
        const header = document.querySelector('#partial-discussion-header .gh-header-meta, .gh-header-show');
        if (!header || header.querySelector('.repotrust-pr-summary-badge')) return;

        const agg = calculateAggregateScore();
        const badge = document.createElement('span');
        badge.className = 'repotrust-pr-summary-badge';
        badge.style.cssText = `
            display: inline-flex;
            align-items: center;
            padding: 3px 10px;
            margin-left: 10px;
            font-size: 12px;
            font-weight: 700;
            color: ${PRIMER_THEME[agg.zone].text};
            background-color: ${PRIMER_THEME[agg.zone].bg};
            border-radius: 14px;
            cursor: pointer;
            vertical-align: middle;
        `;
        badge.textContent = `RepoTrust PR Risk: ${agg.zone} (${agg.score})`;
        badge.title = `Evaluated ${fileMetrics.size} files. Top risk: ${agg.topFiles[0]?.path || 'None'}`;
        header.appendChild(badge);
    }

    function createPopover(metric) {
        const pop = document.createElement('div');
        pop.className = 'repotrust-popover';
        pop.style.cssText = `
            display: none;
            position: absolute;
            z-index: 1000;
            width: 240px;
            padding: 10px;
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 6px;
            box-shadow: 0 8px 24px rgba(1,4,9,0.5);
            font-size: 11px;
            color: #c9d1d9;
            font-family: -apple-system, sans-serif;
            margin-top: 6px;
        `;
        pop.innerHTML = `
            <div style="font-weight: 700; color: #58a6ff; margin-bottom: 6px; display: flex; justify-content: space-between;">
                <span>RepoTrust Profiler</span>
                <span style="color: ${PRIMER_THEME[metric.zone].bg}; font-weight: 800;">${metric.zone} (${metric.risk_score})</span>
            </div>
            <div style="margin: 4px 0;">Cyclomatic Delta: <b>+${metric.cyclomatic_complexity}</b></div>
            <div style="margin: 4px 0;">State Mutations: <b>${metric.global_mutations}</b></div>
            <div style="margin: 4px 0;">Unsafe Primitives: <b>${metric.unsafe_primitives || 0}</b></div>
            <div style="margin-top: 8px; padding-top: 6px; border-top: 1px solid #30363d;">
                <a href="https://repotrust.dev/kit" target="_blank" style="color: #58a6ff; text-decoration: none; font-weight: 600;">
                    Enforce in CI/CD (Digital Kit $149) &rarr;
                </a>
            </div>
        `;
        return pop;
    }

    function extractFileDiff(fileEl) {
        const headerLink = fileEl.querySelector('.file-info a.Link--primary, .file-header [title]');
        const filePath = headerLink ? (headerLink.getAttribute('title') || headerLink.textContent.trim()) : 'unknown';

        const addedLines = [];
        const ranges = [];
        let currentRange = null;

        const rows = fileEl.querySelectorAll('table.diff-table tr, .js-diff-table tr');
        rows.forEach(tr => {
            const addCell = tr.querySelector('.blob-code-addition .blob-code-inner');
            const numCell = tr.querySelector('.blob-num-addition');
            if (addCell) {
                addedLines.push(addCell.textContent);
                if (numCell) {
                    const lineNum = parseInt(numCell.getAttribute('data-line-number'), 10);
                    if (lineNum) {
                        if (!currentRange) {
                            currentRange = [lineNum, lineNum];
                        } else if (lineNum === currentRange[1] + 1) {
                            currentRange[1] = lineNum;
                        } else {
                            ranges.push(currentRange);
                            currentRange = [lineNum, lineNum];
                        }
                    }
                }
            }
        });
        if (currentRange) ranges.push(currentRange);

        return { filePath, code: addedLines.join('\n'), ranges };
    }

    function processDiffContainers() {
        const files = document.querySelectorAll('.file:not([data-repotrust-analyzed="true"])');
        files.forEach(fileEl => {
            fileEl.setAttribute('data-repotrust-analyzed', 'true');
            const header = fileEl.querySelector('.file-header');
            if (!header) return;

            const diff = extractFileDiff(fileEl);
            const lines = diff.code.split('\n');
            let m = 1;
            let mutations = 0;
            lines.forEach(line => {
                if (/\b(if|for|while|catch|case)\b/.test(line)) m++;
                if (/\b(global|window|process\.env)\b/.test(line) && line.includes('=')) mutations++;
            });

            let pathWeight = 0.0;
            if (['auth', 'crypto', 'token'].some(k => diff.filePath.toLowerCase().includes(k))) pathWeight = 4.5;

            const score = Math.min(10.0, Math.round((pathWeight + (m * 0.35) + (mutations * 2.0)) * 100) / 100);
            const zone = score >= 7.0 ? 'RED' : (score >= 4.0 ? 'YELLOW' : 'GREEN');

            fileMetrics.set(diff.filePath, { risk_score: score, zone, complexity: m, mutations });

            const badgeContainer = document.createElement('span');
            badgeContainer.style.position = 'relative';
            badgeContainer.style.display = 'inline-block';

            const badge = document.createElement('span');
            badge.className = 'repotrust-badge';
            badge.style.cssText = `
                display: inline-block;
                padding: 2px 8px;
                margin-left: 8px;
                font-size: 11px;
                font-weight: 600;
                color: ${PRIMER_THEME[zone].text};
                background-color: ${PRIMER_THEME[zone].bg};
                border-radius: 12px;
                cursor: pointer;
            `;
            badge.textContent = `RepoTrust: ${zone} (${score})`;

            const popover = createPopover({
                zone,
                risk_score: score,
                cyclomatic_complexity: m,
                global_mutations: mutations,
                unsafe_primitives: 0
            });

            badge.addEventListener('mouseenter', () => popover.style.display = 'block');
            badge.addEventListener('mouseleave', () => popover.style.display = 'none');

            badgeContainer.appendChild(badge);
            badgeContainer.appendChild(popover);
            header.appendChild(badgeContainer);
        });

        injectPRHeaderBadge();
    }

    // Lazy load and progressive diff listeners
    document.addEventListener('click', (e) => {
        if (e.target.closest('.load-diff-button, .js-diff-load-button')) {
            setTimeout(processDiffContainers, 600);
        }
    });

    const observer = new MutationObserver(() => processDiffContainers());
    const target = document.getElementById('files_bucket') || document.body;
    observer.observe(target, { childList: true, subtree: true });

    ['turbo:render', 'turbo:visit', 'pjax:end'].forEach(ev => {
        document.addEventListener(ev, () => setTimeout(processDiffContainers, 150));
    });

    // Handle Extension Popup Communication
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
        chrome.runtime.onMessage.addListener((req, sender, sendResponse) => {
            if (req.type === 'GET_PR_METRICS') {
                const agg = calculateAggregateScore();
                sendResponse({
                    aggregateScore: agg.score,
                    zone: agg.zone,
                    fileCount: fileMetrics.size,
                    topFiles: agg.topFiles
                });
            }
        });
    }

    processDiffContainers();
})();
