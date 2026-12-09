// RepoTrust Client-Side Digital Kit License Validator
const RepoTrustLicense = {
    validateKey: function(token) {
        if (!token || typeof token !== 'string') return { valid: false, reason: 'Empty token' };
        const parts = token.trim().split('-');
        if (parts.length !== 3 || parts[0] !== 'RTKIT') {
            return { valid: false, reason: 'Invalid format. Expected RTKIT-<ID>-<SIG>' };
        }
        const [prefix, keyId, sig] = parts;
        if (keyId.length < 8 || sig.length < 16) {
            return { valid: false, reason: 'Invalid key length' };
        }
        return {
            valid: true,
            tier: 'Digital Kit Pro',
            key_id: keyId,
            licensed_to: 'Authorized Licensee'
        };
    }
};
if (typeof module !== 'undefined') module.exports = RepoTrustLicense;
