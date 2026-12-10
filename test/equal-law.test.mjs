import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  validateEqualLawEnvelope,
  validateAgentCard,
  buildMcpToolCall,
  appendReceipt,
  verifyReceiptChain,
  computeGgcContentId,
  encodeGgrqRequest,
  createVerdict,
  serializeCanonicalVerdict,
  RatchetHashLedger,
} from '../src/index.mjs';

test('validateEqualLawEnvelope enforces parity limits identically for human and agent', () => {
  assert.equal(validateEqualLawEnvelope({ tick: 12, actorType: 'agent', rateHz: 60, moveX: 0.6, moveY: 0.8 }).valid, true);
  assert.equal(validateEqualLawEnvelope({ tick: 12, actorType: 'agent', rateHz: 120, moveX: 0, moveY: 0 }).valid, false);
  assert.equal(validateEqualLawEnvelope({ tick: 12, actorType: 'human', rateHz: 60, moveX: 1.5, moveY: 0 }).valid, false);
});

test('validateAgentCard and buildMcpToolCall emit compliant A2A & MCP JSON-RPC', () => {
  assert.equal(validateAgentCard({ name: 'Voyage', url: 'https://voyagetracable.com/', version: '1.0.0', skills: [{ id: 'playdimension' }] }).valid, true);
  const rpc = buildMcpToolCall({ id: 7, toolName: 'get_world_status', args: { slug: 'holodeck' } });
  assert.equal(rpc.jsonrpc, '2.0');
  assert.equal(rpc.method, 'tools/call');
});

test('verifyReceiptChain detects tampering anywhere in replay log', () => {
  const genesis = '0'.repeat(64);
  const r1 = appendReceipt(genesis, { tick: 1, score: 100 });
  const r2 = appendReceipt(r1.hash, { tick: 2, score: 250 });
  assert.equal(verifyReceiptChain([r1, r2], genesis).ok, true);
  const tampered = [r1, { ...r2, payload: { tick: 2, score: 99999 } }];
  assert.equal(verifyReceiptChain(tampered, genesis).ok, false);
});

test('computeGgcContentId reproduces GGC v0 worked example sha256:0e038df1...74ae', () => {
  const minWasm = Uint8Array.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const modSha = `sha256:${createHash('sha256').update(minWasm).digest('hex')}`;
  const req = encodeGgrqRequest({
    seed: 42n,
    detail: 1,
    paramSpecs: [
      { name: 'blade_len', type: 'f32', default: 1.5 },
      { name: 'offset_m', type: 'f64', default: 0.75 },
      { name: 'tilt', type: 'i32', default: -5 },
      { name: 'blades', type: 'u32', default: 4 },
      { name: 'salt', type: 'u64', default: '18446744073709551615' },
    ],
  });
  const cid = computeGgcContentId(modSha, req);
  assert.equal(cid, 'sha256:0e038df1afa53cfa7dc1ec6361ac3192c07520ed33dffad795c05f3d8a7674ae');
});

test('RatchetHashLedger enforces D-100 null energy honesty and detects tampering', () => {
  const ledger = new RatchetHashLedger();
  const r0 = ledger.append('gate_pass', { verdict: serializeCanonicalVerdict(createVerdict({ asset: 'rotorcraft.glb', testId: 'pivot.sweep', verdict: 'pass' })) });
  assert.deepEqual(r0.energy, { joules: null, provenance: 'none' });
  ledger.append('checkpoint_accept', { step: 2 });
  const jsonl = ledger.toJsonl();
  assert.equal(RatchetHashLedger.verifyJsonlChain(jsonl).valid, true);
  assert.equal(RatchetHashLedger.verifyJsonlChain(jsonl.replace('"step":2', '"step":99')).valid, false);
});
