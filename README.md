# equal-law-protocol (v1.1.0)

**Equal-Law Human & Agent Gameplay Protocol**: deterministic fixed-tick action envelope validator, GGC v0 content ID and `GGRQ` encoder, canonical verdict serializer, hash-chained `RatchetHashLedger`, A2A 1.0 `agent-card.json` schema verifier, Streamable HTTP MCP request builder, and SHA-256 chain receipts used across [Agent Games](https://agntic.games) and [PlayDimension](https://playdimension.ai).

## What is New in v1.1.0

- `computeGgcContentId` & `encodeGgrqRequest`: Content-addressed WebAssembly generator requests matching GGC v0 conformance fixtures byte-for-byte.
- `createVerdict` & `serializeCanonicalVerdict`: Key-sorted `voyage-verdict` records for Layer A geometry and simulation gates.
- `RatchetHashLedger`: Append-only SHA-256 hash-chained JSONL ledger enforcing honest null energy accounting (`{ joules: null, provenance: "none" }`).

## Verification

```bash
npm test
```

## License

Dual-licensed under [MIT](./LICENSE-MIT) OR [Apache-2.0](./LICENSE-APACHE), copyright Voyage Tracable, LLC ([voyagetracable.com](https://voyagetracable.com)).
