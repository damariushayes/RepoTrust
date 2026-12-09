document.addEventListener('DOMContentLoaded', () => {
    const thresholdSelect = document.getElementById('threshold');
    const pathsInput = document.getElementById('paths');
    const saveBtn = document.getElementById('save-btn');
    const status = document.getElementById('status');

    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.sync) {
        chrome.storage.sync.get(['threshold', 'customPaths'], (res) => {
            if (res.threshold) thresholdSelect.value = res.threshold;
            if (res.customPaths) pathsInput.value = res.customPaths;
        });

        saveBtn.addEventListener('click', () => {
            chrome.storage.sync.set({
                threshold: thresholdSelect.value,
                customPaths: pathsInput.value
            }, () => {
                status.style.display = 'block';
                setTimeout(() => { status.style.display = 'none'; }, 2000);
            });
        });
    }
});