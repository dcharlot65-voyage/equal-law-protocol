# equal-law-protocol (v1.2.0)

**Equal-Law Human & Agent Gameplay Protocol**: deterministic fixed-tick action envelope validator, GGC v0 content ID and `GGRQ` encoder, canonical verdict serializer, hash-chained `RatchetHashLedger`, offline `--no-llm` Skill & MCP Security Scanner, A2A 1.0 + GEO Agent-Readiness Auditor, Streamable HTTP MCP request builder, and SHA-256 chain receipts used across [Agent Games](https://agntic.games) and [PlayDimension](https://playdimension.ai).

## What is New in v1.2.0

- `scanSkillOrMcpManifest(bundle)`: Deterministic `--no-llm` static security gate checking prompt injection (`PI1`-`PI2`), secret/credential exfiltration (`EX1`-`EX2`), MCP tool poisoning (`TP1`-`TP4`), and MCP least-privilege violations (`LP1`-`LP4`) with `0-100` risk scoring.
- `auditAgentAndGeoReadiness({ html, llmsTxt, agentCardJson, mcpUrl })`: Deterministic `0-100` readiness scorer across `Schema.org` JSON-LD, OpenGraph/canonical metadata, `llms.txt`, A2A 1.0 `agent-card.json`, and MCP discovery.

## Verification

```bash
npm test
```

## License

Dual-licensed under [MIT](./LICENSE-MIT) OR [Apache-2.0](./LICENSE-APACHE), copyright Voyage Tracable, LLC ([voyagetracable.com](https://voyagetracable.com)).
