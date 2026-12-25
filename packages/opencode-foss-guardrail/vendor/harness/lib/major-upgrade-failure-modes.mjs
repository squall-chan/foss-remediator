import { parseVersion } from './sca-normalizer.mjs';
import { loadRsiFailureModesOverlay } from '../core/intelligence/rsi-overlay-loader.mjs';

/**
 * 8 Orthogonal Major-Version Upgrade Failure-Mode Categories observed across enterprise banking
 * Java/Spring, JS/TS/React, Python, Go, and .NET production upgrades.
 */
export const FAILURE_MODE_CATEGORIES = Object.freeze({
  SIGNATURE_AND_CONSTRUCTOR_BREAK: 'SIGNATURE_AND_CONSTRUCTOR_BREAK',
  SILENT_DEFAULT_BEHAVIOR_SHIFT: 'SILENT_DEFAULT_BEHAVIOR_SHIFT',
  RETURN_TYPE_SHAPE_AND_NULLABILITY_DRIFT: 'RETURN_TYPE_SHAPE_AND_NULLABILITY_DRIFT',
  EXCEPTION_HIERARCHY_AND_ERROR_CONTRACT_SHIFT: 'EXCEPTION_HIERARCHY_AND_ERROR_CONTRACT_SHIFT',
  SECURITY_HARDENING_REGRESSION: 'SECURITY_HARDENING_REGRESSION',
  ENCODING_PRECISION_AND_LOCALE_DRIFT: 'ENCODING_PRECISION_AND_LOCALE_DRIFT',
  FRAMEWORK_TRANSITIVE_AND_CLASSPATH_SKEW: 'FRAMEWORK_TRANSITIVE_AND_CLASSPATH_SKEW',
  STATE_CONCURRENCY_AND_RESOURCE_LIFECYCLE: 'STATE_CONCURRENCY_AND_RESOURCE_LIFECYCLE'
});

/**
 * Curated deep library major-upgrade failure-mode knowledge base.
 * Each profile describes REAL production failure modes (not just compiler breaks!) and maps them
 * onto the exact SOTA testing patterns (`P1`-`P12`) required to prove upgrade safety.
 */
const LIBRARY_UPGRADE_PROFILES = [
  {
    id: 'snakeyaml-1-to-2',
    match: ({ pkg, fromMajor, toMajor }) => pkg.includes('snakeyaml') && fromMajor < 2 && toMajor >= 2,
    libraryLabel: 'SnakeYAML 1.x -> 2.x',
    modes: [
      {
        code: 'FM-SNAKEYAML-CTOR',
        category: FAILURE_MODE_CATEGORIES.SIGNATURE_AND_CONSTRUCTOR_BREAK,
        severity: 'CRITICAL',
        triggerMethods: ['<init>', 'Constructor', 'SafeConstructor', 'Yaml'],
        mechanism: 'SnakeYAML 2.0 removed zero-arg `new Constructor()`, `new Constructor(Class)`, and `new SafeConstructor()`, requiring an explicit `LoaderOptions` parameter.',
        sotaPatterns: ['P3', 'P6', 'P7'],
        mustAssert: [
          'Verify all YAML parsing entrypoints construct `SafeConstructor(new LoaderOptions())` or typed `Constructor(Type.class, new LoaderOptions())` cleanly.',
          'Verify valid domain YAML payloads deserialize to identical typed fields / Map keys as baseline.'
        ]
      },
      {
        code: 'FM-SNAKEYAML-TAGS',
        category: FAILURE_MODE_CATEGORIES.SECURITY_HARDENING_REGRESSION,
        severity: 'CRITICAL',
        triggerMethods: ['load', 'loadAll', 'loadAs', 'compose'],
        mechanism: 'SnakeYAML 2.x disables arbitrary global Java class tags (`!!javax.script...`, `!!java.net.URL`, custom `!!com.bank.*` tags) by default unless explicitly allowlisted via `TagInspector`. Legitimate configs using custom `!!` tags can break silently or throw `ConstructorException`.',
        sotaPatterns: ['P7', 'P10', 'P12'],
        mustAssert: [
          'Verify all legitimate production YAML schemas (nested maps, lists, decimals, dates, enums) parse identically without custom tag regressions.',
          'Dual-mode CVE-2022-1471 offline exploit test: prove malicious `!!javax.script.ScriptEngineManager` / `!!java.net.URL` tag is rejected with `ConstructorException`/`YAMLException`.'
        ]
      },
      {
        code: 'FM-SNAKEYAML-LIMITS',
        category: FAILURE_MODE_CATEGORIES.SILENT_DEFAULT_BEHAVIOR_SHIFT,
        severity: 'HIGH',
        triggerMethods: ['load', 'loadAll', 'loadAs'],
        mechanism: 'SnakeYAML 2.x enforces `LoaderOptions` limits (max aliases for collections = 50, codePointLimit = 3MB, nestingDepthLimit = 50, `allowDuplicateKeys` behavior) and changes exception subtypes (`YAMLException`/`DuplicateKeyException`), which can break large YAML configs or catch-blocks expecting narrower exceptions.',
        sotaPatterns: ['P4', 'P5', 'P8'],
        mustAssert: [
          'Boundary test nested YAML configs, UTF-8 characters, anchors/aliases, and malformed YAML error mapping in catch blocks.',
          'Assert downstream return-value consumers receive expected numeric/BigDecimal/String types (no silent String-vs-Number coercion drift).'
        ]
      }
    ]
  },
  {
    id: 'spring-boot-2-to-3',
    match: ({ pkg, fromMajor, toMajor }) =>
      (pkg.includes('spring-boot') || pkg.includes('spring-web') || pkg.includes('spring-framework')) &&
      ((pkg.includes('spring-boot') && fromMajor < 3 && toMajor >= 3) || (!pkg.includes('spring-boot') && fromMajor < 6 && toMajor >= 6)),
    libraryLabel: 'Spring Boot 2.x / Spring 5.x -> Spring Boot 3.x / Spring 6.x',
    modes: [
      {
        code: 'FM-SPRING-JAKARTA',
        category: FAILURE_MODE_CATEGORIES.FRAMEWORK_TRANSITIVE_AND_CLASSPATH_SKEW,
        severity: 'CRITICAL',
        triggerMethods: ['*'],
        mechanism: 'Namespace migration `javax.{servlet,persistence,validation,annotation,transaction}.*` -> `jakarta.*` causes `NoClassDefFoundError` / failed `@Valid` validation / unregistered filters across controllers & transitive starters.',
        sotaPatterns: ['P2', 'P6', 'P11'],
        mustAssert: [
          'Full application context bootstrap test verifying beans, filters, interceptors, and Bean Validation (`@NotNull`/`@Valid`) activate cleanly.',
          'Verify HTTP 400 validation error responses still fire on invalid request DTOs.'
        ]
      },
      {
        code: 'FM-SPRING-TRAILING-SLASH',
        category: FAILURE_MODE_CATEGORIES.SILENT_DEFAULT_BEHAVIOR_SHIFT,
        severity: 'HIGH',
        triggerMethods: ['*'],
        mechanism: 'Spring Framework 6 / Boot 3 changed `PathMatchConfigurer.setUseTrailingSlashMatch` default from `true` to `false`: `/api/v1/rates/` now returns HTTP `404` instead of matching `/api/v1/rates`.',
        sotaPatterns: ['P4', 'P7', 'P9'],
        mustAssert: [
          'Test discovered controller endpoints both with and without trailing slashes and query/path parameter edge cases.',
          'Verify HTTP status codes and JSON error body shape (`ProblemDetail` vs legacy `DefaultErrorAttributes`) match caller expectations.'
        ]
      },
      {
        code: 'FM-SPRING-SECURITY-LAMBDA',
        category: FAILURE_MODE_CATEGORIES.SIGNATURE_AND_CONSTRUCTOR_BREAK,
        severity: 'CRITICAL',
        triggerMethods: ['configure', 'authorizeRequests', 'antMatchers', 'csrf'],
        mechanism: 'Spring Security 6 removed `WebSecurityConfigurerAdapter` and `antMatchers()` in favor of `SecurityFilterChain` + `requestMatchers()` + lambda DSL, and changed authorization defaults for error/forward dispatches.',
        sotaPatterns: ['P5', 'P9', 'P10'],
        mustAssert: [
          'Verify authenticated, unauthenticated (401), forbidden (403), and public health/error endpoint contracts remain intact.'
        ]
      }
    ]
  },
  {
    id: 'marked-3-to-12',
    match: ({ pkg, fromMajor, toMajor }) => pkg === 'marked' && fromMajor < 5 && toMajor >= 5,
    libraryLabel: 'marked 3.x/4.x -> 5.x–12.x',
    modes: [
      {
        code: 'FM-MARKED-OPTIONS-REMOVED',
        category: FAILURE_MODE_CATEGORIES.SILENT_DEFAULT_BEHAVIOR_SHIFT,
        severity: 'HIGH',
        triggerMethods: ['marked', 'parse', 'parseInline', 'setOptions', 'use'],
        mechanism: 'marked v5+ removed `mangle` (email obfuscation) and `headerIds`/`headerPrefix` (auto `id="..."` on `<h1>`..`<h6>`) silently; v8+ changed `marked.parse()` return type to `string | Promise<string>` when `async: true` is enabled; deprecated `sanitize` option is completely removed.',
        sotaPatterns: ['P4', 'P7', 'P8'],
        mustAssert: [
          'Assert rendered HTML preserves required structural tags (`<h1>`, `<a>`, `<ul>`, `<code>`, tables) and explicit option flags (`gfm`, `breaks`) using semantic/metamorphic HTML assertions rather than brittle removed `id="..."` attributes.',
          'Assert synchronous string return type (not `[object Promise]`) when downstream code treats output as `string`.'
        ]
      },
      {
        code: 'FM-MARKED-RENDERER-API',
        category: FAILURE_MODE_CATEGORIES.SIGNATURE_AND_CONSTRUCTOR_BREAK,
        severity: 'CRITICAL',
        triggerMethods: ['use', 'Renderer', 'walkTokens'],
        mechanism: 'marked v12+ migrated custom `Renderer` hook methods from positional parameters (`heading(text, level)`) to token-object parameters (`heading({ tokens, depth })`), silently rendering `[object Object]` if custom renderers are not adapted!',
        sotaPatterns: ['P3', 'P6', 'P7', 'P12'],
        mustAssert: [
          'Verify rendered HTML never contains `[object Object]` or `undefined` across headings, links, code blocks, and inline formatting.',
          'Dual-mode XSS/ReDoS regression test: verify malicious `<script>`/`javascript:` or catastrophic backtracking markdown completes fast (<200ms) and safely.'
        ]
      }
    ]
  },
  {
    id: 'mistune-08-to-3',
    match: ({ pkg, fromMajor, toMajor }) => pkg === 'mistune' && fromMajor < 2 && toMajor >= 2,
    libraryLabel: 'mistune 0.8.x -> 2.x/3.x',
    modes: [
      {
        code: 'FM-MISTUNE-API-REWRITE',
        category: FAILURE_MODE_CATEGORIES.SIGNATURE_AND_CONSTRUCTOR_BREAK,
        severity: 'CRITICAL',
        triggerMethods: ['Markdown', 'markdown', 'Renderer', 'create_markdown'],
        mechanism: 'mistune v2/v3 completely replaced `mistune.Markdown(renderer=..., escape=True)` / `mistune.markdown(text, escape=...)` with `mistune.create_markdown(escape=True, plugins=[...])` and `HTMLRenderer`; `escape=True` default & raw HTML passthrough behavior changed.',
        sotaPatterns: ['P3', 'P6', 'P7', 'P10'],
        mustAssert: [
          'Verify markdown rendering output preserves expected semantic HTML elements for headings, lists, emphasis, links, and tables.',
          'Verify raw HTML escaping (`<script>`, `<img onerror=...>`) matches security contract and never injects unescaped XSS.'
        ]
      },
      {
        code: 'FM-MISTUNE-PLUGINS-RETURN',
        category: FAILURE_MODE_CATEGORIES.SILENT_DEFAULT_BEHAVIOR_SHIFT,
        severity: 'HIGH',
        triggerMethods: ['markdown', 'create_markdown'],
        mechanism: 'Tables, strikethrough, and task lists are no longer enabled by default unless `plugins=["table", "strikethrough", "url"]` is passed; malformed/empty inputs and trailing newline formatting differ slightly.',
        sotaPatterns: ['P4', 'P8'],
        mustAssert: [
          'Test nominal markdown with tables/links, empty/None inputs, UTF-8 CJK characters, and return-value downstream string consumption.'
        ]
      }
    ]
  },
  {
    id: 'axios-0-to-1',
    match: ({ pkg, fromMajor, toMajor }) => pkg === 'axios' && fromMajor < 1 && toMajor >= 1,
    libraryLabel: 'axios 0.x -> 1.x',
    modes: [
      {
        code: 'FM-AXIOS-HEADERS-SERIALIZER',
        category: FAILURE_MODE_CATEGORIES.RETURN_TYPE_SHAPE_AND_NULLABILITY_DRIFT,
        severity: 'HIGH',
        triggerMethods: ['get', 'post', 'put', 'delete', 'request', 'create'],
        mechanism: 'axios 1.x replaced plain-object `response.headers` / `config.headers` with `AxiosHeaders` class instances (breaking `Object.keys`/spread or case-sensitive header lookups), changed `paramsSerializer` array encoding (`foo[]=1`), and changed error object shape (`AxiosError.code`, `toJSON()`).',
        sotaPatterns: ['P4', 'P5', 'P9'],
        mustAssert: [
          'Pin exact outbound URL query encoding, request headers (Authorization, Content-Type), timeout behavior, and response header / `response.data` dereferences on a loopback HTTP server.',
          'Pin 4xx/5xx/network error handling (`err.response.status`, `err.code`) in catch blocks.'
        ]
      },
      {
        code: 'FM-AXIOS-REDIRECT-SSRF',
        category: FAILURE_MODE_CATEGORIES.SECURITY_HARDENING_REGRESSION,
        severity: 'HIGH',
        triggerMethods: ['get', 'post', 'request', 'create'],
        mechanism: 'axios 1.x tightened cross-origin redirect header stripping, `baseURL` joining with absolute URLs, and SSRF/proxy handling.',
        sotaPatterns: ['P9', 'P10'],
        mustAssert: [
          'Test `baseURL` + relative path joining and verify absolute-URL SSRF / credential-leak exploit payload does not leak auth headers or escape host.'
        ]
      }
    ]
  },
  {
    id: 'commons-httpclient-replacement',
    match: ({ pkg }) => pkg.includes('commons-httpclient') || pkg.includes('httpclient'),
    libraryLabel: 'Apache Commons HttpClient 3.x / Legacy HTTP Client Upgrade/Replacement',
    modes: [
      {
        code: 'FM-HTTP-WIRE-CONTRACT',
        category: FAILURE_MODE_CATEGORIES.SILENT_DEFAULT_BEHAVIOR_SHIFT,
        severity: 'CRITICAL',
        triggerMethods: ['executeMethod', 'execute', 'get', 'post', 'send'],
        mechanism: 'Replacing `commons-httpclient 3.x` with `java.net.http.HttpClient` or Apache HttpClient 5 silently changes: (1) HTTP 301/302 redirect following (off by default in `java.net.http` vs on for GET in 3.x), (2) connect vs read timeout units & defaults (infinite by default in `java.net.http`!), (3) default charset (`UTF-8` vs `ISO-8859-1`), (4) connection pool & `releaseConnection()` lifecycle, and (5) exception types (`IOException`/`HttpTimeoutException` vs `HttpException`).',
        sotaPatterns: ['P2', 'P5', 'P9', 'P12'],
        mustAssert: [
          'Loopback HTTP stub contract test pinning exact HTTP verb, URI/query encoding, request headers, request body charset (UTF-8/CJK), redirect handling, timeout enforcement, and non-2xx error translation.',
          'Verify response body parsing & downstream consumer keys/BigDecimal precision match baseline identically.'
        ]
      }
    ]
  },
  {
    id: 'jackson-upgrade',
    match: ({ pkg }) => pkg.includes('jackson'),
    libraryLabel: 'Jackson Databind / Core Upgrade',
    modes: [
      {
        code: 'FM-JACKSON-CONSTRAINTS-COERCION',
        category: FAILURE_MODE_CATEGORIES.ENCODING_PRECISION_AND_LOCALE_DRIFT,
        severity: 'HIGH',
        triggerMethods: ['readValue', 'writeValueAsString', 'convertValue', 'readTree'],
        mechanism: 'Newer Jackson releases tighten `StreamReadConstraints` (max string/number/nesting length), polymorphic typing (`activateDefaultTyping` / `PolymorphicTypeValidator`), `BigDecimal` scientific notation vs plain string formatting, unknown-property handling, and Java Time (`LocalDate`/`Instant`) serialization.',
        sotaPatterns: ['P4', 'P7', 'P8', 'P10'],
        mustAssert: [
          'Round-trip serialization/deserialization invariants on exact repo DTO fields including `BigDecimal` trailing zeros (`100.50`), `null`/missing/unknown JSON fields, UTF-8 strings, and dates.',
          'Verify untrusted polymorphic/deep-nesting JSON payload is safely rejected with `JsonProcessingException`.'
        ]
      }
    ]
  },
  {
    id: 'werkzeug-flask-2-to-3',
    match: ({ pkg, fromMajor, toMajor }) => (pkg === 'werkzeug' || pkg === 'flask') && fromMajor < 3 && toMajor >= 3,
    libraryLabel: 'Flask / Werkzeug 2.x -> 3.x',
    modes: [
      {
        code: 'FM-FLASK-WERKZEUG-REMOVALS',
        category: FAILURE_MODE_CATEGORIES.SIGNATURE_AND_CONSTRUCTOR_BREAK,
        severity: 'CRITICAL',
        triggerMethods: ['*'],
        mechanism: 'Flask/Werkzeug 3.0 removed `before_first_request`, `werkzeug.urls.url_quote`/`url_encode`, `Markup` re-exports from `flask`, `app.json_encoder` (replaced by `app.json` `DefaultJSONProvider`), and tightened `Cookie`/header parsing and `max_form_parts` limits.',
        sotaPatterns: ['P2', 'P4', 'P6', 'P9'],
        mustAssert: [
          'Verify all discovered Flask routes boot cleanly via `app.test_client()`, serialize JSON dates/Decimals identically, and preserve 4xx/5xx error JSON contracts.'
        ]
      }
    ]
  },
  {
    id: 'pyjwt-1-to-2',
    match: ({ pkg, fromMajor, toMajor }) => pkg.toLowerCase() === 'pyjwt' && fromMajor < 2 && toMajor >= 2,
    libraryLabel: 'PyJWT 1.x -> 2.x',
    modes: [
      {
        code: 'FM-PYJWT-STR-ALGORITHMS',
        category: FAILURE_MODE_CATEGORIES.RETURN_TYPE_SHAPE_AND_NULLABILITY_DRIFT,
        severity: 'CRITICAL',
        triggerMethods: ['encode', 'decode'],
        mechanism: 'PyJWT 2.0 changed `jwt.encode()` return type from `bytes` to `str` (breaking `.decode("utf-8")` calls on the return value!) and made `algorithms=[...]` mandatory in `jwt.decode()`.',
        sotaPatterns: ['P3', 'P4', 'P5', 'P10'],
        mustAssert: [
          'Verify `jwt.encode()` return type & downstream consumer handling (no `AttributeError: str object has no attribute decode`).',
          'Verify `jwt.decode()` rejects `alg: none`, wrong algorithm, expired token, and tampered signature.'
        ]
      }
    ]
  },
  {
    id: 'logback-12-to-14',
    match: ({ pkg, fromMajor, toMajor }) => pkg.includes('logback') && (fromMajor < 2 || toMajor >= 1),
    libraryLabel: 'Logback 1.2.x -> 1.4.x/1.5.x',
    modes: [
      {
        code: 'FM-LOGBACK-JAKARTA-CONFIG',
        category: FAILURE_MODE_CATEGORIES.FRAMEWORK_TRANSITIVE_AND_CLASSPATH_SKEW,
        severity: 'HIGH',
        triggerMethods: ['*'],
        mechanism: 'Logback 1.4+ requires Java 11+, SLF4J 2.0+, and Jakarta EE (`jakarta.servlet`), and removed deprecated `JoranConfigurator` / `<if>` Janino rules & JNDI lookups.',
        sotaPatterns: ['P2', 'P6'],
        mustAssert: [
          'Verify application startup initializes logging configuration with 0 `SLF4J` binding errors or `ClassNotFoundException`.'
        ]
      }
    ]
  }
];

/**
 * Performs a deep, repository-grounded analysis of a library's major-version upgrade (or replacement)
 * failure modes by combining:
 *   1. Curated library-specific major-upgrade breaking-change & silent-default-shift profiles,
 *   2. Explicit CVE/advisory breakingChanges & security-hardening mechanics, AND
 *   3. Exact intersection with THIS repository's `code-graph.sqlite` call sites — specifically:
 *      - invoked library methods & passed arguments/option keys,
 *      - downstream return-value usage (keys/properties accessed, casts, null guards, caller usage),
 *      - surrounding caught exceptions & branch guards,
 *      - transitive co-consumers & protocol/I/O traits.
 */
export function analyzeMajorUpgradeFailureModes({
  packageKey = '',
  installedVersion = null,
  targetVersion = null,
  ecosystem = 'unknown',
  track = null,
  cveId = null,
  cweId = null,
  cveDescription = null,
  breakingChanges = [],
  methodParamContext = null,
  reachability = null,
  abiDiff = null,
  buildErrorOutput = ''
} = {}) {
  const pkg = String(packageKey || '').toLowerCase();
  const fromV = parseVersion(installedVersion || '0.0.0');
  const toV = parseVersion(targetVersion || installedVersion || '0.0.0');
  const isMajorJump = targetVersion ? toV.major > fromV.major : false;
  const sites = methodParamContext?.callSiteGraph || [];
  const calledMethods = sites.map((s) => String(s.invocation?.libraryMethod || '').toLowerCase());
  const allOptionKeys = Array.from(new Set(sites.flatMap((s) => s.invocation?.optionKeys || [])));
  const allCaught = Array.from(new Set(sites.flatMap((s) => s.invocation?.caughtExceptions || [])));
  const allBranches = Array.from(new Set(sites.flatMap((s) => s.invocation?.branchGuards || [])));
  const allAccessedKeys = Array.from(new Set(sites.flatMap((s) => s.invocation?.returnUsage?.accessedKeysOrProps || [])));
  const allExpectedTypes = Array.from(new Set(sites.flatMap((s) => s.invocation?.returnUsage?.expectedTypes || [])));
  const allNullGuards = Array.from(new Set(sites.flatMap((s) => s.invocation?.returnUsage?.nullGuards || [])));
  const allReturnUsageKinds = Array.from(new Set(sites.flatMap((s) => s.invocation?.returnUsage?.usageKinds || [])));
  const transitiveParents = reachability?.transitiveParents || [];

  const failureModes = [];
  const seenCodes = new Set();

  const pushMode = (mode) => {
    if (!mode?.code || seenCodes.has(mode.code)) return;
    seenCodes.add(mode.code);
    failureModes.push(mode);
  };

  // 1. Match library-specific deep major-upgrade profiles & intersect with repo call sites!
  const matchedProfiles = LIBRARY_UPGRADE_PROFILES.filter((p) =>
    p.match({ pkg, fromMajor: fromV.major, toMajor: toV.major, fromMinor: fromV.minor, toMinor: toV.minor, ecosystem, track })
  );

  for (const prof of matchedProfiles) {
    for (const m of prof.modes) {
      const matchedSites = sites.filter((s) => {
        if (m.triggerMethods.includes('*')) return true;
        const lm = String(s.invocation?.libraryMethod || '').toLowerCase();
        const lc = String(s.invocation?.libraryClass || '').toLowerCase();
        return m.triggerMethods.some((tm) => lm === tm.toLowerCase() || lc.endsWith(tm.toLowerCase()));
      });
      pushMode({
        code: m.code,
        category: m.category,
        severity: m.severity,
        source: `LIBRARY_PROFILE:${prof.id}`,
        libraryTrigger: prof.libraryLabel,
        matchedRepoCallSites: matchedSites.map((s) => `${s.file}:${s.line} (${s.invocation?.libraryClass}.${s.invocation?.libraryMethod})`),
        matchedReturnConsumers: matchedSites
          .flatMap((s) => (s.invocation?.returnUsage?.downstreamLines || []).map((d) => `${s.file}:L${d.line} ${d.code}`))
          .slice(0, 4),
        matchedCaughtExceptions: allCaught,
        concreteFailureMechanism: m.mechanism,
        requiredSotaTestPatterns: m.sotaPatterns,
        mustAssert: m.mustAssert
      });
    }
  }

  // 2. Dynamically synthesize repo-grounded failure modes from ACTUAL return-value usage!
  if (allAccessedKeys.length > 0 || allExpectedTypes.length > 0 || allReturnUsageKinds.length > 0) {
    const returnSites = sites.filter(
      (s) =>
        (s.invocation?.returnUsage?.accessedKeysOrProps?.length || 0) > 0 ||
        (s.invocation?.returnUsage?.expectedTypes?.length || 0) > 0 ||
        (s.invocation?.returnUsage?.downstreamLines?.length || 0) > 0
    );
    pushMode({
      code: 'FM-REPO-RETURN-CONTRACT',
      category: FAILURE_MODE_CATEGORIES.RETURN_TYPE_SHAPE_AND_NULLABILITY_DRIFT,
      severity: 'CRITICAL',
      source: 'CODE_GRAPH_RETURN_FLOW',
      libraryTrigger: `${packageKey} return-value contract across ${returnSites.length || sites.length} call site(s)`,
      matchedRepoCallSites: returnSites.map((s) => `${s.file}:${s.line} (${s.invocation?.exactCallText})`).slice(0, 5),
      matchedReturnConsumers: returnSites
        .flatMap((s) => (s.invocation?.returnUsage?.downstreamLines || []).map((d) => `${s.file}:L${d.line} [${d.usageKinds.join(',')}] ${d.code}`))
        .slice(0, 6),
      matchedCaughtExceptions: [],
      concreteFailureMechanism:
        `Downstream repo code consumes the return value of ${packageKey} via ` +
        [
          allAccessedKeys.length ? `keys/properties [${allAccessedKeys.join(', ')}]` : null,
          allExpectedTypes.length ? `type casts/expectations [${allExpectedTypes.join(', ')}]` : null,
          allNullGuards.length ? `null/empty guards (${allNullGuards.length})` : null,
          allReturnUsageKinds.length ? `patterns [${allReturnUsageKinds.join(', ')}]` : null
        ]
          .filter(Boolean)
          .join(', ') +
        `. Major upgrades frequently alter return types (e.g. bytes vs str, sync vs Promise, plain object vs class instance, null vs empty collection, BigDecimal vs float precision), causing silent runtime crashes downstream even when compilation succeeds!`,
      requiredSotaTestPatterns: ['P1', 'P3', 'P6', 'P7', 'P8', 'P12'],
      mustAssert: [
        ...(allAccessedKeys.length
          ? [`Explicitly assert every downstream-accessed return key/property [${allAccessedKeys.join(', ')}] is present with exact expected type and value.`]
          : []),
        ...(allExpectedTypes.length
          ? [`Explicitly assert return value conforms to expected runtime type(s) [${allExpectedTypes.join(', ')}] without ClassCastException / TypeError / precision loss.`]
          : []),
        'Assert null, empty, and collection-size boundary returns match existing downstream null/empty guards verbatim.'
      ]
    });
  }

  // 3. Exception hierarchy & branch guard shift (cross-referenced against repo's actual catch blocks!)
  if (allCaught.length > 0 || allBranches.length > 0) {
    pushMode({
      code: 'FM-REPO-EXCEPTION-BRANCH',
      category: FAILURE_MODE_CATEGORIES.EXCEPTION_HIERARCHY_AND_ERROR_CONTRACT_SHIFT,
      severity: 'HIGH',
      source: 'CODE_GRAPH_CONTROL_FLOW',
      libraryTrigger: `Catch/branch contract (${allCaught.join(', ') || 'branch guards'})`,
      matchedRepoCallSites: sites
        .filter((s) => (s.invocation?.caughtExceptions?.length || 0) > 0 || (s.invocation?.branchGuards?.length || 0) > 0)
        .map((s) => `${s.file}:${s.line} (${s.invocation?.libraryClass}.${s.invocation?.libraryMethod})`)
        .slice(0, 5),
      matchedReturnConsumers: [],
      matchedCaughtExceptions: allCaught,
      concreteFailureMechanism:
        `The repo explicitly handles [${allCaught.join(', ') || 'error conditions'}] and branches on [${allBranches.slice(0, 3).join('; ') || 'call-site guards'}]. Major upgrades frequently rename exception classes, switch checked vs unchecked exceptions, or alter error payloads, turning handled 400/fallback paths into unhandled 500 outages.`,
      requiredSotaTestPatterns: ['P4', 'P5', 'P7'],
      mustAssert: [
        ...(allCaught.length
          ? [`Trigger the failure path and assert the exact caught exception / mapped HTTP error contract for [${allCaught.join(', ')}].`]
          : []),
        ...(allBranches.length
          ? [`Exercise every branch guard [${allBranches.slice(0, 3).join('; ')}] on both true and false sides.`]
          : [])
      ]
    });
  }

  // 4. Configured option/flag semantic shift (when call sites pass explicit options/kwargs!)
  if (allOptionKeys.length > 0) {
    pushMode({
      code: 'FM-REPO-OPTIONS-SHIFT',
      category: FAILURE_MODE_CATEGORIES.SILENT_DEFAULT_BEHAVIOR_SHIFT,
      severity: 'HIGH',
      source: 'CODE_GRAPH_OPTION_KEYS',
      libraryTrigger: `Configured option/kwarg keys [${allOptionKeys.join(', ')}]`,
      matchedRepoCallSites: sites
        .filter((s) => (s.invocation?.optionKeys?.length || 0) > 0)
        .map((s) => `${s.file}:${s.line} (options: ${s.invocation.optionKeys.join(', ')})`)
        .slice(0, 5),
      matchedReturnConsumers: [],
      matchedCaughtExceptions: [],
      concreteFailureMechanism:
        `Repo passes explicit option keys [${allOptionKeys.join(', ')}]. Major upgrades commonly deprecate, ignore, rename, or invert option flags without compile-time errors (especially in JS/TS options objects and Python **kwargs).`,
      requiredSotaTestPatterns: ['P3', 'P4', 'P7', 'P9'],
      mustAssert: [
        `Pin observable behavior when each passed option key [${allOptionKeys.join(', ')}] is enabled vs omitted so silent option removal fails tests immediately.`
      ]
    });
  }

  // 5. Explicit CVE/advisory breaking changes
  if (Array.isArray(breakingChanges) && breakingChanges.length > 0) {
    pushMode({
      code: 'FM-ADVISORY-BREAKING-DELTA',
      category: FAILURE_MODE_CATEGORIES.SIGNATURE_AND_CONSTRUCTOR_BREAK,
      severity: 'CRITICAL',
      source: 'ADVISORY_BREAKING_CHANGES',
      libraryTrigger: `${packageKey} ${installedVersion || '?'} -> ${targetVersion || '?'}`,
      matchedRepoCallSites: sites.map((s) => `${s.file}:${s.line} (${s.invocation?.libraryClass}.${s.invocation?.libraryMethod})`).slice(0, 5),
      matchedReturnConsumers: [],
      matchedCaughtExceptions: allCaught,
      concreteFailureMechanism: `Documented breaking changes for this upgrade: ${breakingChanges.slice(0, 4).join(' | ')}`,
      requiredSotaTestPatterns: ['P3', 'P6', 'P7', 'P12'],
      mustAssert: breakingChanges.slice(0, 4).map((b) => `Verify repo call sites handle breaking change safely: ${b}`)
    });
  }

  // 6. Security-hardening behavioral regression tied directly to the CVE/CWE
  if (cveId) {
    pushMode({
      code: 'FM-CVE-SECURITY-HARDENING',
      category: FAILURE_MODE_CATEGORIES.SECURITY_HARDENING_REGRESSION,
      severity: 'HIGH',
      source: 'CVE_REPORT_CONTEXT',
      libraryTrigger: `${cveId}${cweId ? ` (${cweId})` : ''}`,
      matchedRepoCallSites: sites.map((s) => `${s.file}:${s.line} (${s.invocation?.libraryClass}.${s.invocation?.libraryMethod})`).slice(0, 4),
      matchedReturnConsumers: [],
      matchedCaughtExceptions: allCaught,
      concreteFailureMechanism:
        `Fixing ${cveId}${cweId ? ` (${cweId})` : ''} introduces stricter input validation/rejection in ${packageKey}${cveDescription ? ` — "${String(cveDescription).slice(0, 220)}"` : ''}. Legitimate edge-case production payloads (special chars, large payloads, legacy encodings) must continue passing while the exploit vector is deterministically blocked.`,
      requiredSotaTestPatterns: ['P7', 'P10', 'P12'],
      mustAssert: [
        `Dual-mode test (FOSS_VERIFY_EXPLOITS): prove exploit vector for ${cveId} is rejected post-upgrade.`,
        'Prove legitimate boundary inputs (UTF-8, decimals, benign special chars) are NOT falsely rejected by the security hardening.'
      ]
    });
  }

  // 7. Transitive / framework linkage & co-consumer skew
  if (transitiveParents.length > 0 || isMajorJump) {
    pushMode({
      code: 'FM-TRANSITIVE-LINKAGE-SKEW',
      category: FAILURE_MODE_CATEGORIES.FRAMEWORK_TRANSITIVE_AND_CLASSPATH_SKEW,
      severity: transitiveParents.length > 0 ? 'HIGH' : 'MEDIUM',
      source: 'DEPENDENCY_GRAPH_CO_CONSUMERS',
      libraryTrigger:
        transitiveParents.length > 0
          ? `Co-consumers [${transitiveParents.slice(0, 5).join(', ')}]`
          : `Major jump ${installedVersion || '?'} -> ${targetVersion || '?'}`,
      matchedRepoCallSites: sites.slice(0, 3).map((s) => `${s.file}:${s.line}`),
      matchedReturnConsumers: [],
      matchedCaughtExceptions: [],
      concreteFailureMechanism:
        transitiveParents.length > 0
          ? `Transitive co-consumers [${transitiveParents.slice(0, 5).join(', ')}] also depend on ${packageKey}; a major bump can trigger runtime NoSuchMethodError / LinkageError / ClassNotFoundException / ESM-vs-CJS mismatch during framework initialization.`
          : `Major upgrade ${installedVersion || '?'} -> ${targetVersion || '?'} may break framework auto-configuration, SPI loaders, or transitive binary compatibility.`,
      requiredSotaTestPatterns: ['P2', 'P6', 'P11'],
      mustAssert: [
        'Run a real application/module bootstrap smoke test with the real upgraded library (never mocked) to prove 0 linkage or context startup failures.'
      ]
    });
  }

  // 8. Protocol I/O / concurrency / precision risk for HTTP, DB, financial, or stateful libraries
  const isIoOrFinancial =
    /http|client|axios|requests|urllib|netty|socket|jdbc|sql|redis|kafka|jackson|decimal|currency|remit|payment|fx|settlement/i.test(
      `${packageKey} ${calledMethods.join(' ')} ${allAccessedKeys.join(' ')}`
    );
  if (isIoOrFinancial) {
    pushMode({
      code: 'FM-IO-PRECISION-STATE',
      category: /http|client|axios|requests|urllib|netty|socket/i.test(packageKey)
        ? FAILURE_MODE_CATEGORIES.STATE_CONCURRENCY_AND_RESOURCE_LIFECYCLE
        : FAILURE_MODE_CATEGORIES.ENCODING_PRECISION_AND_LOCALE_DRIFT,
      severity: 'HIGH',
      source: 'DOMAIN_AND_PROTOCOL_PROFILE',
      libraryTrigger: `${packageKey} I/O, encoding, or financial precision boundary`,
      matchedRepoCallSites: sites.slice(0, 4).map((s) => `${s.file}:${s.line}`),
      matchedReturnConsumers: [],
      matchedCaughtExceptions: allCaught,
      concreteFailureMechanism:
        'Banking services depend on exact UTF-8 encoding, decimal scale/rounding (e.g. `100.50` vs `100.5`), timeout/redirect/header defaults, and thread-safe reuse of shared client/parser instances across concurrent requests.',
      requiredSotaTestPatterns: ['P4', 'P8', 'P9'],
      mustAssert: [
        'Assert UTF-8 / CJK / numeric precision preservation (no floating-point drift or trailing-zero loss on currency/rates).',
        'Verify repeated/concurrent invocations on shared service/parser instances remain deterministic with no state leakage.'
      ]
    });
  }

  // 9. Level-3 Eval-Gated RSI Failure-Modes Overlay (`evals/rsi-overlays/failure-modes-overlay.json`)
  const rsiOverlayModes = loadRsiFailureModesOverlay({ ecosystem, packageKey });
  for (const rm of rsiOverlayModes.slice(0, 4)) {
    const safeCode = `FM-RSI-${String(rm.id || 'OVERLAY').toUpperCase().replace(/[^A-Z0-9-]/g, '-').slice(0, 32)}`;
    pushMode({
      code: safeCode,
      category: FAILURE_MODE_CATEGORIES.SILENT_DEFAULT_BEHAVIOR_SHIFT,
      severity: rm.severity || 'HIGH',
      source: 'LEVEL3_RSI_FAILURE_MODES_OVERLAY',
      libraryTrigger: `${rm.packageKey || packageKey} (${rm.errorArchetype || 'HARVESTED_PRODUCTION_MISS'})`,
      matchedRepoCallSites: sites.slice(0, 4).map((s) => `${s.file}:${s.line}`),
      matchedReturnConsumers: [],
      matchedCaughtExceptions: allCaught,
      concreteFailureMechanism:
        rm.mitigationHint ||
        `Level-3 RSI harvested production regression for ${rm.packageKey || packageKey} (${rm.errorArchetype}).`,
      requiredSotaTestPatterns: rm.requiredSotaTestPatterns || ['P3', 'P6', 'P7'],
      mustAssert: [
        ...(rm.avoidActions?.length ? [`Avoid previously failed action(s): ${rm.avoidActions.join(', ')}.`] : []),
        `Verify harvested Level-3 RSI regression scenario (${rm.id}) does not recur on upgraded library.`
      ]
    });
  }

  const allRequiredSotaPatterns = Array.from(new Set(failureModes.flatMap((m) => m.requiredSotaTestPatterns || []))).sort();
  const retiredMethodImpacts = detectRetiredOrChangedMethodImpacts({
    packageKey,
    installedVersion,
    targetVersion,
    methodParamContext,
    abiDiff,
    failureModes,
    buildErrorOutput
  });

  return {
    schemaVersion: '1.1.0',
    packageKey,
    installedVersion,
    targetVersion,
    ecosystem,
    isMajorJump,
    matchedProfileIds: matchedProfiles.map((p) => p.id),
    rsiOverlayMatchesCount: rsiOverlayModes.length,
    totalFailureModes: failureModes.length,
    criticalFailureModes: failureModes.filter((m) => m.severity === 'CRITICAL').length,
    requiredSotaPatterns: allRequiredSotaPatterns,
    retiredMethodImpacts,
    returnContractSummary: {
      accessedKeysOrProps: allAccessedKeys,
      expectedTypes: allExpectedTypes,
      nullGuardsCount: allNullGuards.length,
      usageKinds: allReturnUsageKinds
    },
    failureModes
  };
}

const KNOWN_RETIRED_METHOD_MIGRATIONS = [
  {
    matchPkg: /snakeyaml/i,
    fromMaxMajor: 1,
    toMinMajor: 2,
    symbolRe: /(?:<init>|Constructor|SafeConstructor|Yaml)/i,
    symbol: 'new Constructor() / new SafeConstructor() / new Yaml()',
    changeKind: 'CONSTRUCTOR_RETIRED',
    reason: 'SnakeYAML 2.0 retired zero-arg Constructor/SafeConstructor constructors in favor of explicit LoaderOptions.',
    concreteFixStrategy: 'Instantiate `new LoaderOptions()` and pass it to `new SafeConstructor(loaderOptions)` or `new Constructor(TargetClass.class, loaderOptions)`.',
    codeExampleBefore: 'Yaml yaml = new Yaml(new Constructor(RateConfig.class));',
    codeExampleAfter: 'LoaderOptions opts = new LoaderOptions();\nYaml yaml = new Yaml(new Constructor(RateConfig.class, opts));'
  },
  {
    matchPkg: /spring-security|spring-boot/i,
    fromMaxMajor: 5,
    toMinMajor: 3,
    symbolRe: /(?:WebSecurityConfigurerAdapter|antMatchers|authorizeRequests)/i,
    symbol: 'WebSecurityConfigurerAdapter / antMatchers() / authorizeRequests()',
    changeKind: 'METHOD_AND_BASECLASS_RETIRED',
    reason: 'Spring Security 6 / Boot 3 removed WebSecurityConfigurerAdapter and antMatchers() completely.',
    concreteFixStrategy: 'Replace subclassing with a `@Bean SecurityFilterChain filterChain(HttpSecurity http)` using `authorizeHttpRequests` + `requestMatchers(...)` lambda DSL.',
    codeExampleBefore: 'http.authorizeRequests().antMatchers("/health").permitAll();',
    codeExampleAfter: 'http.authorizeHttpRequests(auth -> auth.requestMatchers("/health").permitAll());'
  },
  {
    matchPkg: /\bmarked\b/i,
    fromMaxMajor: 4,
    toMinMajor: 5,
    symbolRe: /(?:marked|parse|setOptions|Renderer|use|heading|link)/i,
    symbol: 'marked(src, { mangle, headerIds, sanitize }) / Renderer(text, level)',
    changeKind: 'OPTIONS_AND_SIGNATURE_RETIRED',
    reason: 'marked v5+ removed `mangle`, `headerIds`, `sanitize`; v12+ migrated Renderer methods to token objects `{ tokens, depth }`.',
    concreteFixStrategy: 'Use `marked.parse(src, { gfm: true, breaks: ... })` (remove retired options) and adapt custom Renderer hooks to destructure token objects.',
    codeExampleBefore: 'marked(md, { sanitize: true, headerIds: false });',
    codeExampleAfter: 'marked.parse(md, { gfm: true }); // apply DOMPurify/sanitizer externally'
  },
  {
    matchPkg: /\bmistune\b/i,
    fromMaxMajor: 1,
    toMinMajor: 2,
    symbolRe: /(?:Markdown|markdown|Renderer)/i,
    symbol: 'mistune.Markdown(renderer=..., escape=True)',
    changeKind: 'API_RETIRED',
    reason: 'mistune v2/v3 replaced `mistune.Markdown(escape=...)` with `mistune.create_markdown(escape=True, plugins=[...])`.',
    concreteFixStrategy: 'Switch to `mistune.create_markdown(escape=True, plugins=["table", "strikethrough", "url"])` and `HTMLRenderer`.',
    codeExampleBefore: 'md = mistune.Markdown(escape=True)',
    codeExampleAfter: 'md = mistune.create_markdown(escape=True, plugins=["table", "url"])'
  },
  {
    matchPkg: /\bjackson-databind\b/i,
    fromMaxMajor: 2,
    toMinMajor: 2,
    symbolRe: /enableDefaultTyping/i,
    symbol: 'ObjectMapper.enableDefaultTyping()',
    changeKind: 'UNSAFE_METHOD_RETIRED',
    reason: 'Jackson deprecated/removed unsafe `enableDefaultTyping()` due to CWE-502 polymorphic deserialization RCE.',
    concreteFixStrategy: 'Replace with `activateDefaultTyping(BasicPolymorphicTypeValidator.builder().allowIfSubType("com.yourorg.").build(), ...)` or remove polymorphic typing.',
    codeExampleBefore: 'mapper.enableDefaultTyping();',
    codeExampleAfter: 'mapper.activateDefaultTyping(BasicPolymorphicTypeValidator.builder().allowIfBaseType(AllowedBase.class).build(), ObjectMapper.DefaultTyping.NON_FINAL);'
  },
  {
    matchPkg: /\bwerkzeug\b/i,
    fromMaxMajor: 2,
    toMinMajor: 3,
    symbolRe: /(?:safe_str_cmp|url_quote|url_encode|url_decode|parse_rule)/i,
    symbol: 'werkzeug.security.safe_str_cmp / werkzeug.urls.url_quote',
    changeKind: 'METHOD_RETIRED',
    reason: 'Werkzeug 3.0 removed `safe_str_cmp` and legacy `werkzeug.urls.url_*` helpers.',
    concreteFixStrategy: 'Replace `safe_str_cmp` with Python stdlib `hmac.compare_digest` and `url_quote`/`url_encode` with `urllib.parse.quote`/`urlencode`.',
    codeExampleBefore: 'from werkzeug.security import safe_str_cmp',
    codeExampleAfter: 'import hmac  # use hmac.compare_digest(a, b)'
  },
  {
    matchPkg: /\bpyyaml\b|\byaml\b/i,
    fromMaxMajor: 5,
    toMinMajor: 6,
    symbolRe: /\bload\b/i,
    symbol: 'yaml.load(stream) without Loader',
    changeKind: 'SIGNATURE_BREAKING_REQUIREMENT',
    reason: 'PyYAML 6.0 removed default Loader on `yaml.load(stream)`, throwing TypeError unless explicit `SafeLoader` or `yaml.safe_load()` is used.',
    concreteFixStrategy: 'Replace `yaml.load(data)` with `yaml.safe_load(data)` (or `yaml.load(data, Loader=yaml.SafeLoader)`).',
    codeExampleBefore: 'cfg = yaml.load(raw_yaml)',
    codeExampleAfter: 'cfg = yaml.safe_load(raw_yaml)'
  }
];

/**
 * Detects methods/constructors retired, removed, or signature-changed during a major upgrade
 * by combining curated upgrade profiles, 0-token ABI diff intersections, and real compiler/runtime errors.
 */
export function detectRetiredOrChangedMethodImpacts({
  packageKey = '',
  installedVersion = null,
  targetVersion = null,
  methodParamContext = null,
  abiDiff = null,
  failureModes = [],
  buildErrorOutput = ''
} = {}) {
  const pkg = String(packageKey || '').toLowerCase();
  const fromMajor = installedVersion ? parseVersion(installedVersion).major : 0;
  const toMajor = targetVersion ? parseVersion(targetVersion).major : fromMajor + 1;
  const sites = Array.isArray(methodParamContext?.callSiteGraph) ? methodParamContext.callSiteGraph : [];
  const impacts = [];
  const seen = new Set();

  const pushImpact = (entry) => {
    const key = `${entry.changeKind}:${String(entry.symbol || '').toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    impacts.push(entry);
  };

  for (const rule of KNOWN_RETIRED_METHOD_MIGRATIONS) {
    if (!rule.matchPkg.test(pkg)) continue;
    if (toMajor < rule.toMinMajor) continue;
    const matchedSites = sites
      .filter((s) => rule.symbolRe.test(`${s.invocation?.libraryClass || ''}.${s.invocation?.libraryMethod || ''} ${s.invocation?.exactCallText || ''}`))
      .map((s) => `${s.file}:${s.line} (${s.invocation?.exactCallText || s.invocation?.libraryMethod})`);
    if (matchedSites.length > 0 || (fromMajor <= rule.fromMaxMajor && toMajor >= rule.toMinMajor)) {
      pushImpact({
        source: matchedSites.length > 0 ? 'CALL_SITE_MATCHED_RETIREMENT' : 'LIBRARY_UPGRADE_RETIREMENT_CATALOG',
        symbol: rule.symbol,
        changeKind: rule.changeKind,
        affectedSites: matchedSites,
        reason: rule.reason,
        concreteFixStrategy: rule.concreteFixStrategy,
        codeExampleBefore: rule.codeExampleBefore,
        codeExampleAfter: rule.codeExampleAfter
      });
    }
  }

  for (const brk of abiDiff?.impactedCallSites || abiDiff?.breakingChanges || []) {
    pushImpact({
      source: 'ABI_DIFF_BYTECODE_EXACT',
      symbol: brk.symbol || `${brk.className || ''}.${brk.methodName || ''}`,
      changeKind: brk.changeKind || 'REMOVED_METHOD',
      affectedSites: Array.isArray(brk.matchedRepoCalls) ? brk.matchedRepoCalls : [],
      reason: `ABI diff between ${installedVersion || 'old'} and ${targetVersion || 'new'} detected ${brk.changeKind || 'breaking change'}: old="${brk.oldSignature || ''}" -> new="${(brk.newSignatures || []).join(' | ') || 'REMOVED'}".`,
      concreteFixStrategy: (brk.newSignatures || []).length > 0
        ? `Update repo call sites to match replacement overload: ${(brk.newSignatures || []).slice(0, 2).join(' OR ')}.`
        : `Method/symbol was retired in ${targetVersion || 'target version'}; migrate call sites to the replacement API or wrap behind a local micro-seam adapter.`,
      codeExampleBefore: brk.oldSignature || null,
      codeExampleAfter: (brk.newSignatures || [])[0] || null
    });
  }

  const errText = String(buildErrorOutput || '');
  if (errText) {
    const errPatterns = [
      { re: /cannot find symbol[\s\S]{0,120}?symbol:\s*(?:method|class|constructor)\s+([^\r\n]+)/gi, kind: 'COMPILER_MISSING_SYMBOL' },
      { re: /no suitable constructor found for\s+([^\r\n]+)/gi, kind: 'COMPILER_CONSTRUCTOR_BREAK' },
      { re: /NoSuchMethodError:\s*([^\r\n]+)/gi, kind: 'RUNTIME_NOSUCHMETHOD' },
      { re: /AttributeError:\s*module\s+['"][^'"]+['"]\s+has no attribute\s+['"]([^'"]+)['"]/gi, kind: 'PYTHON_RETIRED_ATTRIBUTE' },
      { re: /TypeError:\s*([A-Za-z0-9_.$]+)\s+is not a function/gi, kind: 'JS_RETIRED_FUNCTION' }
    ];
    for (const ep of errPatterns) {
      for (const m of errText.matchAll(ep.re)) {
        const sym = String(m[1] || '').trim().slice(0, 120);
        if (!sym) continue;
        pushImpact({
          source: 'LIVE_BUILD_ERROR_FEEDBACK',
          symbol: sym,
          changeKind: ep.kind,
          affectedSites: sites.slice(0, 4).map((s) => `${s.file}:${s.line}`),
          reason: `Real build/test execution failed with ${ep.kind} referencing retired/changed symbol "${sym}".`,
          concreteFixStrategy: `Inspect the call-site surrounding lines and migrate "${sym}" to the replacement API in ${packageKey}@${targetVersion || 'target'}, preserving exact return-value & exception contracts verified by characterization tests.`,
          codeExampleBefore: null,
          codeExampleAfter: null
        });
      }
    }
  }

  return {
    hasRetiredMethodBreaks: impacts.length > 0,
    count: impacts.length,
    impacts
  };
}

export function renderMajorUpgradeFailureModesMarkdown(analysis) {
  if (!analysis || !Array.isArray(analysis.failureModes) || analysis.failureModes.length === 0) {
    return [];
  }
  const lines = [
    '## Deep Major-Version Upgrade Failure-Mode Analysis (Library × Repo Call-Site Intersection)',
    '',
    `- **Upgrade Target:** \`${analysis.packageKey}\` (\`${analysis.installedVersion || '?'} -> ${analysis.targetVersion || 'REPLACE'}\`) | **Matched Profiles:** ${analysis.matchedProfileIds.length ? analysis.matchedProfileIds.map((p) => `\`${p}\``).join(', ') : 'Dynamic Code-Graph Analysis'}`,
    `- **Identified Failure Modes:** **${analysis.totalFailureModes}** (${analysis.criticalFailureModes} CRITICAL) | **Required SOTA Patterns:** ${analysis.requiredSotaPatterns.map((p) => `\`${p}\``).join(', ')}`,
    ...(analysis.returnContractSummary?.accessedKeysOrProps?.length || analysis.returnContractSummary?.expectedTypes?.length
      ? [
          `- **Downstream Return-Value Contract Observed:** keys/props=\`${analysis.returnContractSummary.accessedKeysOrProps.join(', ') || 'none'}\`, expectedTypes=\`${analysis.returnContractSummary.expectedTypes.join(', ') || 'dynamic'}\`, usagePatterns=\`${analysis.returnContractSummary.usageKinds.join(', ') || 'direct'}\``
        ]
      : []),
    ''
  ];

  for (const fm of analysis.failureModes) {
    lines.push(`### ${fm.code} — ${fm.category} (${fm.severity})`);
    lines.push(`- **Trigger:** ${fm.libraryTrigger}`);
    if (fm.matchedRepoCallSites?.length) {
      lines.push(`- **Matched Repo Call Sites:** ${fm.matchedRepoCallSites.map((s) => `\`${s}\``).join(', ')}`);
    }
    if (fm.matchedReturnConsumers?.length) {
      lines.push(`- **Downstream Return-Value Consumers:** ${fm.matchedReturnConsumers.map((s) => `\`${s}\``).join('; ')}`);
    }
    lines.push(`- **Failure Mechanism:** ${fm.concreteFailureMechanism}`);
    lines.push(`- **Required SOTA Testing Patterns:** ${fm.requiredSotaTestPatterns.map((p) => `\`${p}\``).join(', ')}`);
    for (const a of fm.mustAssert || []) {
      lines.push(`  - Must assert: ${a}`);
    }
    lines.push('');
  }
  if (analysis.retiredMethodImpacts?.impacts?.length > 0) {
    lines.push('### Retired / Signature-Changed Library Methods & Concrete Fix Guidance', '');
    for (const rm of analysis.retiredMethodImpacts.impacts) {
      lines.push(`- **\`${rm.symbol}\`** (\`${rm.changeKind}\` | source: \`${rm.source}\`)`);
      lines.push(`  - **Why It Breaks:** ${rm.reason}`);
      if (rm.affectedSites?.length) {
        lines.push(`  - **Affected Repo Call Sites:** ${rm.affectedSites.map((s) => `\`${s}\``).join(', ')}`);
      }
      lines.push(`  - **Concrete Fix Strategy:** ${rm.concreteFixStrategy}`);
      if (rm.codeExampleBefore && rm.codeExampleAfter) {
        lines.push(`  - **Migration Sketch:** \`${rm.codeExampleBefore.replace(/\n/g, ' ')}\` -> \`${rm.codeExampleAfter.replace(/\n/g, ' ')}\``);
      }
    }
    lines.push('');
  }
  return lines;
}
