// Adapter: an encrypted store with one master key and a local access log,
// both run by the service. A common minimal design.
'use strict';
const crypto = require('crypto');
const seal = (k, txt) => { const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', k, iv); const ct = Buffer.concat([c.update(txt), c.final()]); return { iv, ct, tag: c.getAuthTag() }; };
const open = (k, b) => { try { const d = crypto.createDecipheriv('aes-256-gcm', k, b.iv); d.setAuthTag(b.tag); return Buffer.concat([d.update(b.ct), d.final()]).toString(); } catch { return null; } };

module.exports = () => {
  const master = crypto.randomBytes(32);
  const store = new Map(), tags = new Map(), grants = new Map(), log = [];
  return {
    name: 'plain-store',
    title: 'Encrypted store, one master key, local log',
    setup(records) { for (const r of records) { store.set(r.id, seal(master, r.text)); tags.set(r.id, r.tag); } },
    grant(name, t) { grants.set(name, { tags: t, revoked: false }); },
    revoke(name) { const g = grants.get(name); if (g) g.revoked = true; },
    read(name, id, purpose) {
      const g = grants.get(name);
      const ok = !!g && !g.revoked && g.tags.includes(tags.get(id)) && store.has(id);
      log.push({ who: name, ids: [id], kind: ok ? 'read' : 'denied', purpose });
      return ok ? { ok, text: open(master, store.get(id)) } : { ok, why: 'not allowed' };
    },
    forget(id) { store.delete(id); log.push({ who: 'owner', ids: [id], kind: 'forget' }); return { ok: true, receipt: null }; },
    feed() { return { entries: log.slice() }; },
    operatorSilentRead(id) { return store.has(id) ? open(master, store.get(id)) : null; },
    tamperHistory() { log.pop(); return false; },
    captureAll(id) { return store.get(id); },
    decryptWithRemainingState(snap) { return open(master, snap); },
    verifyExternally() { return { signed: false, anchored: false }; },
    oneKeyHolderRead(id) { return open(master, store.get(id)); },
    priorShareAttack(name, id) { const stolen = Buffer.from(master); const ct = store.get(id); this.forget(id); return open(stolen, ct); },
  };
};
