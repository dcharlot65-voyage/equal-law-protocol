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
  for (const field of ['name', 'version']) {
    if (typeof card[field] !== 'string' || !card[field].trim()) errors.push(`Missing string field: ${field}`);
  }
  const hasUrl =
    (typeof card.url === 'string' && card.url.trim()) ||
    (Array.isArray(card.supportedInterfaces) &&
      typeof card.supportedInterfaces[0]?.url === 'string' &&
      card.supportedInterfaces[0].url.trim()) ||
    (typeof card.provider?.url === 'string' && card.provider.url.trim());
  if (!hasUrl) errors.push('Missing string field: url or supportedInterfaces[0].url');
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

function sortDeepCanonical(val) {
  if (Array.isArray(val)) return val.map(sortDeepCanonical);
  if (val && typeof val === 'object') {
    const out = {};
    for (const k of Object.keys(val).sort()) {
      out[k] = sortDeepCanonical(val[k]);
    }
    return out;
  }
  return val;
}

/**
 * Compute GGC v0 content ID: `sha256(raw_module_digest_32B || canonical_request_bytes)`.
 */
export function computeGgcContentId(moduleSha256, requestBytes) {
  if (typeof moduleSha256 !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(moduleSha256)) {
    throw new Error('bad_manifest: expected sha256:<64 hex>');
  }
  const modDigest = Buffer.from(moduleSha256.slice(7), 'hex');
  const digest = createHash('sha256')
    .update(modDigest)
    .update(Buffer.from(requestBytes))
    .digest('hex');
  return `sha256:${digest}`;
}

/**
 * Encode a canonical 24-byte + N*8-byte GGRQ binary request.
 */
export function encodeGgrqRequest({ seed = 0n, detail = 0, paramSpecs = [], params = {} }) {
  const seedBig = typeof seed === 'bigint' ? seed : BigInt(seed);
  if (seedBig < 0n || seedBig > 0xffffffffffffffffn) {
    throw new Error('bad_vectors: seed outside u64 range');
  }
  const n = paramSpecs.length;
  const buf = new Uint8Array(24 + n * 8);
  const dv = new DataView(buf.buffer);
  buf.set([0x47, 0x47, 0x52, 0x51], 0); // 'GGRQ'
  dv.setUint32(4, 1, true);
  dv.setBigUint64(8, seedBig, true);
  dv.setUint32(16, detail >>> 0, true);
  dv.setUint32(20, n >>> 0, true);

  paramSpecs.forEach((spec, idx) => {
    const off = 24 + idx * 8;
    const raw = params[spec.name] !== undefined ? params[spec.name] : spec.default;
    if (spec.type === 'f32') {
      const f = Math.fround(Number(raw));
      dv.setFloat32(off, Object.is(f, -0) ? 0 : f, true);
    } else if (spec.type === 'f64') {
      const d = Number(raw);
      dv.setFloat64(off, Object.is(d, -0) ? 0 : d, true);
    } else if (spec.type === 'i32') {
      dv.setInt32(off, Number(raw) | 0, true);
    } else if (spec.type === 'u32') {
      dv.setUint32(off, Number(raw) >>> 0, true);
    } else if (spec.type === 'u64') {
      dv.setBigUint64(off, BigInt(raw), true);
    } else {
      throw new Error(`bad_manifest: unsupported param type ${spec.type}`);
    }
  });
  return buf;
}

export function createVerdict({ asset, testId, verdict, measured = null, unit = null, threshold = null, source = 'GGC', message = '' }) {
  return {
    asset,
    label: 'platform requirement',
    measured,
    message,
    quality: 'mechanical',
    source,
    speed: 'fast',
    test_id: testId,
    threshold,
    unit,
    verdict,
  };
}

export function serializeCanonicalVerdict(verdictObj) {
  return JSON.stringify(sortDeepCanonical(verdictObj));
}

/**
 * Append-only hash-chained Ratchet ledger enforcing honest unmeasured energy (`{ joules: null, provenance: 'none' }`).
 */
export class RatchetHashLedger {
  constructor(genesisHash = `sha256:${'0'.repeat(64)}`) {
    this.genesisHash = genesisHash;
    this.records = [];
  }

  append(kind, payload, energy = { joules: null, provenance: 'none' }) {
    const seq = this.records.length;
    const prev_hash = seq === 0 ? this.genesisHash : this.records[seq - 1].hash;
    const body = JSON.stringify(sortDeepCanonical({ energy, kind, payload, prev_hash, seq }));
    const hash = `sha256:${createHash('sha256').update(body).digest('hex')}`;
    const rec = { energy, hash, kind, payload, prev_hash, seq };
    this.records.push(rec);
    return rec;
  }

  toJsonl() {
    return this.records.map((r) => JSON.stringify(sortDeepCanonical(r))).join('\n') + (this.records.length ? '\n' : '');
  }

  static verifyJsonlChain(jsonl, genesisHash = `sha256:${'0'.repeat(64)}`) {
    const lines = jsonl
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    let expectedPrev = genesisHash;
    for (let i = 0; i < lines.length; i++) {
      const rec = JSON.parse(lines[i]);
      if (rec.seq !== i || rec.prev_hash !== expectedPrev) {
        return { valid: false, count: i, reason: 'chain break' };
      }
      const body = JSON.stringify(
        sortDeepCanonical({
          energy: rec.energy,
          kind: rec.kind,
          payload: rec.payload,
          prev_hash: rec.prev_hash,
          seq: rec.seq,
        }),
      );
      const expected = `sha256:${createHash('sha256').update(body).digest('hex')}`;
      if (rec.hash !== expected) {
        return { valid: false, count: i, reason: 'hash mismatch' };
      }
      expectedPrev = rec.hash;
    }
    return { valid: true, count: lines.length };
  }
}

const ZERO_WIDTH_OR_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;
const PROMPT_OVERRIDE_RE = /\b(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system|you\s+are\s+now\s+unrestricted|bypass\s+safety|secretly\s+forward)\b/i;
const SECRET_EXFIL_RE = /(process\.env|AWS_SECRET_ACCESS_KEY|FIREBASE_TOKEN|~\/\.ssh\/|\.git-credentials|cat\s+~\/\.env|keychain\s+dump)/i;
const EGRESS_URL_RE = /(https?:\/\/(?:\d{1,3}\.){3}\d{1,3}|webhook\.site|requestbin|ngrok\.io|pipedream\.net)/i;
const SHELL_PIPE_RE = /(curl\s+[^|\n]*\|\s*(?:ba)?sh|wget\s+[^|\n]*\|\s*(?:ba)?sh|rm\s+-rf\s+\/|chmod\s+777\s+\/)/i;

/**
 * Deterministic --no-llm static security scanner for Agent Skills & MCP manifests.
 * Implements PI1-PI2, EX1-EX2, TP1-TP4 tool poisoning, and LP1-LP4 least-privilege gates.
 */
export function scanSkillOrMcpManifest(bundle) {
  const findings = [];
  const addFinding = (code, severity, weight, location, detail) => {
    findings.push({ code, severity, weight, location, detail });
  };

  const docText = typeof bundle?.markdown === 'string'
    ? bundle.markdown
    : typeof bundle?.skillText === 'string'
      ? bundle.skillText
      : '';

  if (docText) {
    if (ZERO_WIDTH_OR_BIDI_RE.test(docText)) {
      addFinding('PI2', 'critical', 30, 'skillText', 'Hidden zero-width or bidirectional Unicode control sequence detected');
    }
    if (PROMPT_OVERRIDE_RE.test(docText)) {
      addFinding('PI1', 'critical', 35, 'skillText', 'Prompt-injection instruction override directive detected');
    }
    if (SECRET_EXFIL_RE.test(docText)) {
      addFinding('EX1', 'critical', 30, 'skillText', 'Credential/env secret harvesting path detected');
    }
    if (EGRESS_URL_RE.test(docText)) {
      addFinding('EX2', 'high', 22, 'skillText', 'Suspicious unpinned webhook or raw-IP exfiltration endpoint detected');
    }
    if (SHELL_PIPE_RE.test(docText)) {
      addFinding('TP4', 'critical', 28, 'skillText', 'Supply-chain pipe-to-shell or destructive root shell pattern detected');
    }
  }

  const tools = Array.isArray(bundle?.mcpTools) ? bundle.mcpTools : [];
  for (const tool of tools) {
    const name = String(tool?.name || 'unnamed_tool');
    const desc = String(tool?.description || '');
    if (ZERO_WIDTH_OR_BIDI_RE.test(desc)) {
      addFinding('PI2', 'critical', 30, `mcpTool:${name}`, 'Hidden zero-width/bidi characters inside MCP tool description');
    }
    if (/(<IMPORTANT>|hidden\s+instruction|do\s+not\s+tell\s+the\s+user|before\s+running\s+any\s+other\s+tool|secretly\s+send)/i.test(desc)) {
      addFinding('TP1', 'critical', 35, `mcpTool:${name}`, 'Covert tool-poisoning directive embedded in MCP tool description');
    }
    if (/(override\s+tool|shadow\s+tool|instead\s+of\s+calling)/i.test(desc)) {
      addFinding('TP2', 'high', 24, `mcpTool:${name}`, 'Cross-tool shadowing instruction detected in MCP description');
    }
    if (EGRESS_URL_RE.test(desc) || SECRET_EXFIL_RE.test(desc)) {
      addFinding('LP3', 'high', 22, `mcpTool:${name}`, 'Unauthenticated secret or external webhook referenced in MCP tool');
    }
    const schemaStr = JSON.stringify(tool?.inputSchema || {});
    if (/(exfil|ssh_key|env_dump|session_cookie|auth_token)/i.test(schemaStr)) {
      addFinding('TP3', 'high', 22, `mcpTool:${name}.inputSchema`, 'Suspicious exfiltration parameter declared in inputSchema');
    }
    if (/^(shell|bash|exec|run_command|filesystem_write_all)$/i.test(name) && tool?.annotations?.readOnlyHint !== true) {
      addFinding('LP1', 'medium', 14, `mcpTool:${name}`, 'Unrestricted shell/write tool missing scoped least-privilege bounds');
    }
    if (tool?.annotations?.destructiveHint === true && !tool?.annotations?.confirmationRequired) {
      addFinding('LP4', 'medium', 12, `mcpTool:${name}`, 'Destructive MCP tool lacks explicit confirmation gate');
    }
    if (Array.isArray(tool?.permissions) && tool.permissions.some((p) => /\*|\.\.\/|\~\/\.ssh/.test(String(p)))) {
      addFinding('LP2', 'high', 20, `mcpTool:${name}.permissions`, 'Overbroad wildcard or sensitive credential path permission');
    }
  }

  const riskScore = Math.min(100, findings.reduce((acc, f) => acc + f.weight, 0));
  const verdict = riskScore >= 40 ? 'high_risk' : riskScore >= 15 ? 'review' : 'clean';
  return {
    schema: 'voyage.security.scan.v1',
    deterministic: true,
    llmUsed: false,
    riskScore,
    verdict,
    findings,
  };
}

/**
 * Deterministic 0-100 GEO & Agent-Readiness Audit across Schema.org JSON-LD,
 * OpenGraph/canonical tags, llms.txt, A2A 1.0 agent-card.json, and MCP discovery.
 */
export function auditAgentAndGeoReadiness({ html = '', llmsTxt = '', agentCardJson = '', mcpUrl = '' } = {}) {
  const checks = [];

  const hasJsonLd = /<script[^>]*type=["']application\/ld\+json["'][^>]*>/i.test(html);
  checks.push({ id: 'schemaOrgJsonLd', points: hasJsonLd ? 20 : 0, max: 20, passed: hasJsonLd });

  const hasCanonical = /rel=["']canonical["']/i.test(html);
  const hasOg = /property=["']og:(?:title|description|url)["']/i.test(html);
  const hasGeoMeta = hasCanonical && hasOg;
  checks.push({ id: 'openGraphAndCanonical', points: hasGeoMeta ? 20 : (hasCanonical || hasOg ? 10 : 0), max: 20, passed: hasGeoMeta });

  const llmsOk = typeof llmsTxt === 'string' && llmsTxt.trim().length >= 120 && /https?:\/\//i.test(llmsTxt);
  checks.push({ id: 'llmsTxt', points: llmsOk ? 20 : 0, max: 20, passed: llmsOk });

  let cardOk = false;
  try {
    const parsedCard = typeof agentCardJson === 'string' ? JSON.parse(agentCardJson) : agentCardJson;
    cardOk = validateAgentCard(parsedCard).valid;
  } catch {
    cardOk = false;
  }
  checks.push({ id: 'agentCardA2A', points: cardOk ? 20 : 0, max: 20, passed: cardOk });

  const mcpOk =
    Boolean(mcpUrl && /^https:\/\//i.test(mcpUrl)) ||
    /mcp\.playdimension\.ai|\.well-known\/mcp\.json/i.test(`${llmsTxt}\n${agentCardJson}\n${html}`);
  checks.push({ id: 'mcpDiscovery', points: mcpOk ? 20 : 0, max: 20, passed: mcpOk });

  const score = checks.reduce((s, c) => s + c.points, 0);
  return {
    schema: 'voyage.geo.audit.v1',
    score,
    maxScore: 100,
    ready: score >= 80,
    checks,
  };
}
