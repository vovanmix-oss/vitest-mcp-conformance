# Contributing

Contributions are welcome. Every pull request must satisfy three engineering invariants:

1. **Zero LLM / Zero Telemetry:** All parsers, validators, and protocol runners in this repository must remain 100% deterministic, offline-capable systems code with zero runtime telemetry.
2. **Strict TypeScript (`tsc --noEmit`):** Code must compile cleanly under `strict: true` and `noUncheckedIndexedAccess: true`.
3. **Deterministic Test Fixtures (`npm test`):** Every bug fix or rule addition must include a deterministic Vitest unit test covering both positive detection and zero-false-positive clean inputs.

## Local Workflow

```bash
npm install
npm run typecheck
npm run build
npm test
```
