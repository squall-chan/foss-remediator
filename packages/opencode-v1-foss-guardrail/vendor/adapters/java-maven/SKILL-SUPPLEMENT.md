# Java / Maven (Spring Boot) Adapter Supplement

Load this supplement whenever `foss-state` or `foss-sca` identifies `ecosystem: "java-maven"`.

## Minimal-Impact Rules for Spring Boot / Maven
1. **Two-Pass Parent/BOM-First Remediation (Never Pin Children Before Parent):**
   - Always evaluate `<parent>` POMs and `<dependencyManagement>` `<scope>import</scope>` BOMs in **Pass 1** before child CVEs.
   - If a same-major EOL-safe parent/BOM bump resolves child CVEs, upgrade `<parent>` / BOM first, strip stale manual overrides (`<=` new parent managed version) so they cannot silently downgrade the upgraded parent, and close resolved children as `SUBSUMED_BY_PARENT_UPGRADE`.
   - **Never** classify a `<parent>` or imported BOM as `UNREACHABLE` (Track A/B) and **never** detach from an internal corporate parent POM (`com.hkbank:*`).
2. **Cohesive BOM Family Overrides & Compatibility-Boundary Gate:**
   - When the `<parent>` is locked (Major Track D or unpatched Corporate Track E), override tightly coupled families atomically via Spring Boot properties (`<jackson-bom.version>`, `<netty.version>`, `<tomcat.version>`, `<spring-framework.version>`, `<spring-security.version>`, `<logback.version>`, `<log4j2.version>`) or a family BOM import placed **strictly before** existing `<scope>import</scope>` BOMs (Maven first-declaration-wins rule), annotated with `<!-- FOSS-REMEDIATOR TEMPORARY OVERRIDE (<CVE-ID>): ... -->`.
   - **Hard Compatibility Guard:** Never tactically pin Spring Framework 6+, Spring Security 6+, Tomcat 10+, Logback 1.4+, or Hibernate 6+ inside a Spring Boot `2.7.x` (`javax.*`) / Java `< 17` app—bundle under the Parent BOM Track D major upgrade plan.
3. **Transitive Conflict Guard:** Always check `mvnw dependency:tree` (`coConsumers`) before pinning a transitive version across a major boundary (e.g., SnakeYAML `1.33 -> 2.2` with Spring Boot `YamlPropertySourceLoader`).
3. **Characterization Testing Without Refactoring Naive MVC:**
   - Use `@SpringBootTest` + `@AutoConfigureMockMvc` against external HTTP endpoints + in-memory H2 DB.
   - Never refactor fat `@RestController` or `@Service` classes into Hexagonal ports just to write unit tests.
4. **Offline Exploit Regression Proofs on JDK 17:**
   - For deserialization CVEs (e.g., SnakeYAML `CVE-2022-1471`), assert `ConstructorException`/`YAMLException` when feeding a harmless gadget tag (`!!java.net.URL [...]`).
   - For interpolation/SSRF CVEs (e.g., Text4Shell `CVE-2022-42889`), spin up an in-process loopback `com.sun.net.httpserver.HttpServer` canary (`127.0.0.1`) inside JUnit—works 100% offline on stock JDK 17 without Nashorn.
5. **Hybrid Deterministic Support:**
   - For repetitive framework/namespace migrations on approved Track D upgrades, optionally run `mvnw org.openrewrite.maven:rewrite-maven-plugin:dryRun` first and inspect `japicmp`/`revapi` diffs before making surgical call-site fixes.
6. **Forbidden Flags:** Never pass `-DskipTests`, `-Dmaven.test.skip=true`, or `-DfailIfNoTests=false`.
