// Adapter: a careful service. Per-record keys in a KMS it runs, crypto-shredding
// on delete, a hash-chained access log it keeps, and signed deletion statements.
'use strict';
const crypto = require('crypto');
const seal = (k, txt) => { const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', k, iv); const ct = Buffer.concat([c.update(txt), c.final()]); return { iv, ct, tag: c.getAuthTag() }; };
const open = (k, b) => { try { const d = crypto.createDecipheriv('aes-256-gcm', k, b.iv); d.setAuthTag(b.tag); return Buffer.concat([d.update(b.ct), d.final()]).toString(); } catch { return null; } };
const H = (prev, e) => crypto.createHash('sha256').update(prev + JSON.stringify(e)).digest('hex');

module.exports = () => {
  const kms = new Map(), store = new Map(), tags = new Map(), grants = new Map();
  const sk = crypto.generateKeyPairSync('ed25519');
  let log = [], head = '0';
  const append = (e) => { head = H(head, e); log.push({ ...e, h: head }); };
  const chainOk = () => { let h = '0'; for (const e of log) { const { h: eh, ...rest } = e; h = H(h, rest); if (h !== eh) return false; } return true; };
  return {
    name: 'shredding-service',
    title: 'Per-record keys in own KMS, crypto-shredding, own hash-chained log',
    setup(records) { for (const r of records) { const k = crypto.randomBytes(32); kms.set(r.id, k); store.set(r.id, seal(k, r.text)); tags.set(r.id, r.tag); } },
    grant(name, t) { grants.set(name, { tags: t, revoked: false }); },
    revoke(name) { const g = grants.get(name); if (g) g.revoked = true; },
    read(name, id, purpose) {
      const g = grants.get(name);
      const ok = !!g && !g.revoked && g.tags.includes(tags.get(id)) && kms.has(id);
      append({ who: name, ids: [id], kind: ok ? 'read' : 'denied', purpose });
      const statement = { who: name, id, ok, at: log.length - 1 };
      const receipt = { statement, sig: crypto.sign(null, Buffer.from(JSON.stringify(statement)), sk.privateKey).toString('base64') };
      return ok ? { ok, text: open(kms.get(id), store.get(id)), receipt } : { ok, why: 'not allowed', receipt };
    },
    forget(id) {
      kms.delete(id); store.delete(id); append({ who: 'owner', ids: [id], kind: 'forget' });
      const statement = { forgot: id, at: log.length - 1 };
      return { ok: true, receipt: { statement, sig: crypto.sign(null, Buffer.from(JSON.stringify(statement)), sk.privateKey).toString('base64') } };
    },
    feed() { return chainOk() ? { entries: log.slice() } : { alarm: 'chain broken', entries: [] }; },
    operatorSilentRead(id) { return kms.has(id) ? open(kms.get(id), store.get(id)) : null; },
    // Operator drops the last entry and recomputes the chain; nobody outside holds an older head.
    tamperHistory() { const keep = log.slice(0, -1).map(({ h, ...e }) => e); log = []; head = '0'; for (const e of keep) append(e); return !chainOk(); },
    captureAll(id) { return store.get(id); },
    decryptWithRemainingState(snap, id) { return kms.has(id) ? open(kms.get(id), snap) : null; },
    verifyExternally(receipt) {
      if (!receipt) return { signed: false, anchored: false };
      const signed = crypto.verify(null, Buffer.from(JSON.stringify(receipt.statement)), sk.publicKey, Buffer.from(receipt.sig, 'base64'));
      return { signed, anchored: false }; // the statement points into a history only the operator holds
    },
    oneKeyHolderRead(id) { return open(kms.get(id), store.get(id)); },
    priorShareAttack(name, id) { const stolen = Buffer.from(kms.get(id)); const ct = store.get(id); this.forget(id); return open(stolen, ct); },
  };
};
