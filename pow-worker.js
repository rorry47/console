'use strict';
// One worker, bounded lifetime controlled by the page. Native SHA-256.
self.onmessage = async ({data}) => {
    const {token,bits} = data || {};
    if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token) || !Number.isInteger(bits) || bits < 16 || bits > 22) return;
    self.onmessage = null;
    try {
        if (!self.crypto || !crypto.subtle) throw new Error('HTTPS required');
        const encoder = new TextEncoder();
        const whole = Math.floor(bits / 8), rest = bits % 8;
        const matches = buffer => {
            const bytes = new Uint8Array(buffer);
            for (let i = 0; i < whole; i++) if (bytes[i] !== 0) return false;
            return !rest || (bytes[whole] >>> (8 - rest)) === 0;
        };
        // Small batches amortize async overhead without unbounded queues.
        for (let base = 0; base < 4294967296; base += 32) {
            const results = await Promise.all(Array.from({length:32}, (_,i) =>
                crypto.subtle.digest('SHA-256',encoder.encode(token + ':' + (base+i)))));
            const index = results.findIndex(matches);
            if (index !== -1) { self.postMessage({nonce:String(base+index)}); return; }
        }
        self.postMessage({error:'No proof found. Please retry.'});
    } catch (_) { self.postMessage({error:'SHA-256 unavailable. Use HTTPS and retry.'}); }
};
