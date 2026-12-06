import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateEqualLawEnvelope,
  validateAgentCard,
  buildMcpToolCall,
  appendReceipt,
  verifyReceiptChain,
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
