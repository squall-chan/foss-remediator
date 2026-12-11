# Java / Maven (Spring Boot) Adapter Supplement

Load this supplement whenever `foss-state` or `foss-sca` identifies `ecosystem: "java-maven"`.

## Minimal-Impact Rules for Spring Boot / Maven
1. **Prefer BOM & Property Alignment:** When a library is managed by `spring-boot-starter-parent` (e.g., `snakeyaml.version`, `commons-io.version`), update the single Maven property rather than duplicating `<version>` blocks across child modules.
2. **Transitive Conflict Guard:** Always check `mvnw dependency:tree` (`coConsumers`) before pinning a transitive version across a major boundary (e.g., SnakeYAML `1.33 -> 2.2` with Spring Boot `YamlPropertySourceLoader`).
3. **Characterization Testing Without Refactoring Naive MVC:**
   - Use `@SpringBootTest` + `@AutoConfigureMockMvc` against external HTTP endpoints + in-memory H2 DB.
   - Never refactor fat `@RestController` or `@Service` classes into Hexagonal ports just to write unit tests.
4. **Offline Exploit Regression Proofs on JDK 17:**
   - For deserialization CVEs (e.g., SnakeYAML `CVE-2022-1471`), assert `ConstructorException`/`YAMLException` when feeding a harmless gadget tag (`!!java.net.URL [...]`).
   - For interpolation/SSRF CVEs (e.g., Text4Shell `CVE-2022-42889`), spin up an in-process loopback `com.sun.net.httpserver.HttpServer` canary (`127.0.0.1`) inside JUnit—works 100% offline on stock JDK 17 without Nashorn.
5. **Hybrid Deterministic Support:**
   - For repetitive framework/namespace migrations on approved Track D upgrades, optionally run `mvnw org.openrewrite.maven:rewrite-maven-plugin:dryRun` first and inspect `japicmp`/`revapi` diffs before making surgical call-site fixes.
6. **Forbidden Flags:** Never pass `-DskipTests`, `-Dmaven.test.skip=true`, or `-DfailIfNoTests=false`.
