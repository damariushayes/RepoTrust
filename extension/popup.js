document.addEventListener('DOMContentLoaded', () => {
    let currentMetrics = null;
    const riskPill = document.getElementById('risk-pill');
    const highRiskList = document.getElementById('high-risk-list');
    const exportBtn = document.getElementById('export-btn');
    const exportSarifBtn = document.getElementById('export-sarif-btn');
    const proIndicator = document.getElementById('pro-indicator');
    const tokenInput = document.getElementById('session-token');

    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.sync) {
        chrome.storage.sync.get(['licenseKey'], (res) => {
            if (res.licenseKey && typeof RepoTrustLicense !== 'undefined') {
                const validation = RepoTrustLicense.validateKey(res.licenseKey);
                if (validation.valid) proIndicator.style.display = 'inline-block';
            }
        });
    }

    if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (!tabs[0]?.id) return;
            chrome.tabs.sendMessage(tabs[0].id, { type: 'GET_PR_METRICS' }, (res) => {
                if (!res) return;
                currentMetrics = res;
                riskPill.textContent = `${res.zone} (${res.aggregateScore})`;
                riskPill.style.backgroundColor = res.zone === 'RED' ? '#cf222e' : (res.zone === 'YELLOW' ? '#bf8700' : '#2da44e');
                if (res.topFiles && res.topFiles.length > 0) {
                    highRiskList.innerHTML = res.topFiles.map(f => `
                        <div class="file-item">
                            <span style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 200px;" title="${f.path}">${f.path.split('/').pop()}</span>
                            <span style="font-weight: 700; color: ${f.zone === 'RED' ? '#cf222e' : '#e3b341'}">${f.score}</span>
                        </div>
                    `).join('');
                }
            });
        });
    }

    exportBtn.addEventListener('click', () => {
        const payload = {
            report_version: "1.0",
            timestamp: new Date().toISOString(),
            aggregate_score: currentMetrics ? currentMetrics.aggregateScore : 0.0,
            zone: currentMetrics ? currentMetrics.zone : "GREEN",
            top_risk_files: currentMetrics ? currentMetrics.topFiles : []
        };
        downloadBlob(JSON.stringify(payload, null, 2), "repotrust-audit-report.json");
    });

    exportSarifBtn.addEventListener('click', () => {
        const sarif = {
            $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            version: "2.1.0",
            runs: [{
                tool: { driver: { name: "RepoTrust Engine", semanticVersion: "1.1.0" } },
                results: (currentMetrics?.topFiles || []).map(f => ({
                    ruleId: "RT-RISK-HIGH",
                    message: { text: `File risk threshold exceeded with score ${f.score}` },
                    locations: [{ physicalLocation: { artifactLocation: { uri: f.path } } }]
                }))
            }]
        };
        downloadBlob(JSON.stringify(sarif, null, 2), "repotrust-audit.sarif");
    });

    function downloadBlob(content, filename) {
        const blob = new Blob([content], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        if (typeof chrome !== 'undefined' && chrome.downloads) {
            chrome.downloads.download({ url, filename });
        }
    }

    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.session) {
        chrome.storage.session.get(['github_pat'], (r) => { if (r.github_pat) tokenInput.value = r.github_pat; });
        tokenInput.addEventListener('input', (e) => chrome.storage.session.set({ github_pat: e.target.value }));
    }
});