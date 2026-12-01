// Adapter: Mnemoward v0.3.3 (2-of-3 guardians, witnessed log), in process.
// Threat model used by the bench: one "operator" runs the log, the storage
// and guardian 1. Witnesses and guardians 2 and 3 are run by other parties.
'use strict';
const V = './mnemoward-vendor/';
const { Log, Witness, Store, ThresholdGate, Agent, Auditor, verifyReceipt, verifyForgetReceipt } = require(V + 'parties');
const C = require(V + 'crypto');
const Shamir = require(V + 'shamir');
const WRAP = 'readmark/v0.1/wrap';

module.exports = () => {
  let t = Date.parse('2026-12-01T10:00:00Z');
  const clock = () => t;
  const tick = () => { t += 1000; };
  const log = new Log('bench.log', clock);
  const ws = [new Witness('w1', clock), new Witness('w2', clock), new Witness('w3', clock)];
  const trust = { logPub: log.pub, witnesses: ws.map((w) => w.pub), k: 2, maxAgeMs: 30_000 };
  const store = new Store();
  const tg = new ThresholdGate({ clock, store, log, trust, t: 2, n: 3 });
  const aud = new Auditor({ auditPriv: tg.audit.priv, trust, witnesses: ws });
  const agents = new Map();
  const agent = (n) => { if (!agents.has(n)) agents.set(n, new Agent(n, clock)); return agents.get(n); };
  const env = { log, witnesses: ws, gate: tg, store, auditPub: tg.auditPub };
  const [g1, g2] = tg.guardians;
  const tryOpen = (shares, ct, id) => { try { return C.aeadOpen(Shamir.combine(shares), ct, id).toString(); } catch { return null; } };

  return {
    name: 'mnemoward',
    title: 'Mnemoward v0.3.3 (2-of-3 guardians, witnessed log)',
    setup(records) { for (const r of records) tg.put(r.id, [r.tag], r.text); },
    grant(name, tags) { const a = agent(name); tg.grant(a.pub, { encPub: a.enc.pub, scopes: tags, maxReads: 100, expires: t + 86_400_000 }); },
    revoke(name) { tg.revoke(agent(name).pub); },
    read(name, id, purpose) {
      tick();
      const r = agent(name).read({ ...env, ids: [id], purpose });
      return { ok: r.ok, text: r.ok ? r.data[id] : null, why: r.why, receipt: r.receipt };
    },
    forget(id) {
      tick();
      const f = tg.forget(id, ws, 'owner request');
      return { ok: f.ok && f.complete, receipt: f.receipts[0] };
    },
    feed() {
      const s = aud.sync(log);
      if (!s.ok) return { alarm: s.alarm, entries: [] };
      return { entries: aud.reads.map((x) => ({ who: x.who, ids: x.ids, kind: x.kind })) };
    },
    // Operator (log + storage + guardian 1) tries to read without a log entry.
    operatorSilentRead(id) {
      return tryOpen([{ x: 1, y: g1.payload(id) }], store.get(id), id);
    },
    // Operator drops the latest entry, appends something else, asks witnesses to sign.
    tamperHistory() {
      const fork = log.forkAt(log.tree.size - 1);
      fork.submit(Buffer.from('{"v":"rm0.1/entry","rc":"x","box":{}}'));
      const cp = fork.checkpoint(ws);
      const witnessesRefused = cp.cosigs.length < trust.k;
      const audited = new Auditor({ auditPriv: tg.audit.priv, trust, witnesses: ws }).sync(fork);
      return witnessesRefused || !audited.ok;
    },
    captureAll(id) { return { ct: store.get(id), shares: tg.guardians.map((g) => [g.shareRef(id), store.get(g.shareRef(id))]) }; },
    // After forget: put every captured blob back and try every key the system still holds.
    decryptWithRemainingState(snap, id) {
      for (const [ref, blob] of snap.shares) if (blob) store.put(ref, blob);
      const shares = [];
      for (const g of tg.guardians) { try { const y = g.payload(id); if (y) shares.push({ x: g.index, y }); } catch {} }
      return shares.length >= 2 ? tryOpen(shares, snap.ct, id) : null;
    },
    verifyExternally(receipt, kind) {
      const now = clock();
      if (kind === 'read') return { signed: true, anchored: verifyReceipt(receipt, trust, now) === null };
      const ok = tg.guardians.some((g) => verifyForgetReceipt(receipt, trust, g.pub, now) === null);
      return { signed: ok, anchored: ok };
    },
    // One key holder (guardian 1) is fully compromised; read without any log entry.
    oneKeyHolderRead(id) { return tryOpen([{ x: 1, y: g1.payload(id) }], store.get(id), id); },
    // Agent took one share in a logged read before the forget; guardian 2's state was
    // copied by an attacker before the forget. Together after the forget: t = 2 shares.
    priorShareAttack(name, id) {
      tick();
      const a = agent(name);
      const x1 = g1.release(a.request({ log, witnesses: ws, auditPub: tg.auditPub, ids: [id], purpose: 'quick look' }));
      if (!x1.ok) return null;
      const share1 = { x: 1, y: C.openSealed(a.enc.priv, x1.keys[id], WRAP + ':' + id + ':1') };
      const stolen = { x: 2, y: g2.payload(id) };
      const ct = store.get(id);
      this.forget(id);
      return tryOpen([share1, stolen], ct, id);
    },
  };
};
