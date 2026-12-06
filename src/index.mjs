import { createHash } from 'node:crypto';

/**
 * Validate Equal-Law human-agent parity rules:
 * humans and AI agents operate under identical fixed-tick rate, latency floor, and action envelope.
 */
export function validateEqualLawEnvelope(envelope, { maxRateHz = 60, maxActionNorm = 1.0001 } = {}) {
  const errors = [];
  if (!envelope || typeof envelope !== 'object') return { valid: false, errors: ['Envelope must be an object'] };
  if (!Number.isInteger(envelope.tick) || envelope.tick < 0) errors.push('tick must be a non-negative integer');
  if (!['human', 'agent'].includes(envelope.actorType)) errors.push('actorType must be human or agent');
  if (typeof envelope.rateHz !== 'number' || envelope.rateHz <= 0 || envelope.rateHz > maxRateHz) {
    errors.push(`rateHz must satisfy 0 < rateHz <= ${maxRateHz}`);
  }
  const ax = Number(envelope.moveX ?? 0);
  const ay = Number(envelope.moveY ?? 0);
  if (!Number.isFinite(ax) || !Number.isFinite(ay) || Math.hypot(ax, ay) > maxActionNorm) {
    errors.push('Movement vector magnitude exceeds Equal-Law unit circle');
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Validate minimal A2A 1.0 agent-card.json structure.
 */
export function validateAgentCard(card) {
  const errors = [];
  if (!card || typeof card !== 'object') return { valid: false, errors: ['Card must be an object'] };
  for (const field of ['name', 'url', 'version']) {
    if (typeof card[field] !== 'string' || !card[field].trim()) errors.push(`Missing string field: ${field}`);
  }
  if (!Array.isArray(card.skills) || card.skills.length === 0) errors.push('skills must be a non-empty array');
  return { valid: errors.length === 0, errors };
}

/**
 * Build a JSON-RPC 2.0 Streamable HTTP MCP tools/call request payload.
 */
export function buildMcpToolCall({ id = 1, toolName, args = {} }) {
  return {
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: {
      name: String(toolName),
      arguments: args,
    },
  };
}

/**
 * Deterministic SHA-256 hash-chain receipt log for verifiable replays.
 */
export function appendReceipt(prevHash, framePayload) {
  const canonical = JSON.stringify(framePayload);
  const hash = createHash('sha256').update(`${prevHash}:${canonical}`).digest('hex');
  return { prevHash, payload: framePayload, hash };
}

export function verifyReceiptChain(chain, genesisHash = '0'.repeat(64)) {
  let expectedPrev = genesisHash;
  for (let i = 0; i < chain.length; i++) {
    const item = chain[i];
    if (item.prevHash !== expectedPrev) return { ok: false, failedIndex: i, reason: 'prevHash mismatch' };
    const expectedHash = createHash('sha256')
      .update(`${item.prevHash}:${JSON.stringify(item.payload)}`)
      .digest('hex');
    if (item.hash !== expectedHash) return { ok: false, failedIndex: i, reason: 'hash mismatch' };
    expectedPrev = item.hash;
  }
  return { ok: true, count: chain.length, tipHash: expectedPrev };
}
