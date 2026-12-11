# Node.js / TypeScript Adapter Supplement

- Prefer `package.json` `overrides` (npm) or `pnpm.overrides` for transitive minor/patch security pins before upgrading parent frameworks.
- Use `supertest` + `vitest`/`jest` for black-box Express/Fastify HTTP Golden Master characterization tests without refactoring controllers.
- Run `tsc --noEmit` alongside tests on Track D major upgrades to capture exact upstream type diffs.
- Enforce `minEolMonths >= 3` against Node.js LTS & Express/Next.js/NestJS release schedules.
