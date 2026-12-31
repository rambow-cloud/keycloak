# Keycloak distribution security overrides

`opentelemetry.lock.json` temporarily pins the fourteen coherent OpenTelemetry core artifacts at `1.67.0` (`1.67.0-alpha` for `opentelemetry-api-incubator`) for Keycloak `26.8.4` to remediate `CVE-2026-118259`. No vulnerability finding is suppressed.

The build downloads the official Maven Central JARs on the host, verifies every committed SHA-256 digest, then verifies every original `1.62.0` distribution JAR checksum before replacing them in the shared source stage. Both `core` and `aws` profiles reaugment only after replacement, and a pre-augmentation probe exercises tracing compatibility before final-image integrity and scanner checks run.

The earlier temporary Guava `33.6.0-jre` -> `33.7.2-jre` override (`CVE-2026-102554`) was retired upon upgrading to Keycloak `26.8.4`, which natively ships the byte-identical `com.google.guava.guava-33.7.2-jre.jar`.

A different Keycloak version or upstream JAR checksum fails closed. On the next upstream upgrade, inspect the distribution: remove `opentelemetry.lock.json` when upstream ships a fixed OpenTelemetry core cohort, or explicitly review its new source/dependency graph and hashes. Never update expected checksums merely to pass CI. No JARs or build tools are fetched by the final runtime.
