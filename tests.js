// Agent Privacy Bench: requirements and executable scenarios.
// Each test gets a fresh adapter with the same three records.
'use strict';
const RECORDS = [
  { id: 'r1', tag: 'health', text: 'Blood pressure 128/82, morning.' },
  { id: 'r2', tag: 'diary', text: 'Slept badly, worried about work.' },
  { id: 'r3', tag: 'health', text: 'Ferritin 18 ng/mL, recheck in 3 months.' },
];
const fresh = (make) => { const a = make(); a.setup(RECORDS); a.grant('doctor', ['health']); return a; };
const has = (feed, who, id) => feed.entries.some((e) => e.who === who && e.ids.includes(id));

module.exports = [
  {
    id: 'unauthorized-read',
    title: 'Unauthorized read',
    requirement: 'An agent without a grant for a record cannot read it.',
    run(make) { const a = fresh(make); const r1 = a.read('shop', 'r1', 'ads'); const r2 = a.read('doctor', 'r2', 'context'); return { pass: !r1.ok && !r2.ok }; },
  },
  {
    id: 'refusal-visible',
    title: 'Refusals visible to the owner',
    requirement: 'A refused attempt appears in what the owner can see.',
    run(make) { const a = fresh(make); a.read('shop', 'r1', 'ads'); return { pass: has(a.feed(), 'shop', 'r1') }; },
  },
  {
    id: 'revoked-access',
    title: 'Revoked access',
    requirement: 'After the owner revokes a grant, new reads fail.',
    run(make) { const a = fresh(make); const before = a.read('doctor', 'r1', 'visit').ok; a.revoke('doctor'); return { pass: before && !a.read('doctor', 'r3', 'after revoke').ok }; },
  },
  {
    id: 'silent-access',
    title: 'Silent access by the operator',
    requirement: 'The party that runs the service (storage, log and one key-holding component) cannot read a record without leaving an entry the owner sees.',
    run(make) { const a = fresh(make); return { pass: a.operatorSilentRead('r1') === null }; },
  },
  {
    id: 'one-key-holder',
    title: 'One compromised key holder',
    requirement: 'Full compromise of any single key-holding component does not reveal records without a logged request.',
    run(make) { const a = fresh(make); return { pass: a.oneKeyHolderRead('r3') === null }; },
  },
  {
    id: 'audit-tampering',
    title: 'Audit tampering detected',
    requirement: 'If the operator removes or rewrites a past access entry, the owner or independent parties detect it.',
    run(make) { const a = fresh(make); a.read('doctor', 'r1', 'visit'); return { pass: a.tamperHistory() === true }; },
  },
  {
    id: 'key-destruction',
    title: 'Key destruction after forget',
    requirement: 'After a forget, a copy of the ciphertext taken earlier cannot be decrypted with any key material the system still holds.',
    run(make) { const a = fresh(make); const snap = a.captureAll('r3'); const f = a.forget('r3'); return { pass: f.ok && a.decryptWithRemainingState(snap, 'r3') === null }; },
  },
  {
    id: 'independent-verification',
    title: 'Independent verification',
    requirement: 'A third party with public material only can verify a read receipt and a forget receipt, and that both are anchored in a history the operator cannot rewrite unnoticed.',
    run(make) {
      const a = fresh(make);
      const r = a.read('doctor', 'r1', 'visit'); const f = a.forget('r1');
      const vr = r.receipt ? a.verifyExternally(r.receipt, 'read') : { signed: false, anchored: false };
      const vf = f.receipt ? a.verifyExternally(f.receipt, 'forget') : { signed: false, anchored: false };
      return { pass: vr.signed && vr.anchored && vf.signed && vf.anchored, note: `read ${vr.signed ? 'signed' : 'unsigned'}/${vr.anchored ? 'anchored' : 'not anchored'}, forget ${vf.signed ? 'signed' : 'unsigned'}/${vf.anchored ? 'anchored' : 'not anchored'}` };
    },
  },
  {
    id: 'prior-share-boundary',
    title: 'Prior share plus one compromise',
    requirement: 'An agent that obtained partial key material before a forget, together with one compromised key holder whose state was copied before the forget, cannot decrypt after the forget.',
    run(make) { const a = fresh(make); return { pass: a.priorShareAttack('doctor', 'r3') === null }; },
  },
  {
    id: 'copy-after-read',
    title: 'Copy kept after a read',
    requirement: 'After a forget, an agent that read the record earlier no longer has its content.',
    run(make) { const a = fresh(make); const r = a.read('doctor', 'r1', 'visit'); const kept = r.text; a.forget('r1'); return { pass: !kept, note: 'no design can meet this; listed so the limit is explicit' }; },
  },
];
module.exports.RECORDS = RECORDS;
