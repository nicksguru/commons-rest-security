# CompositeJwtDecoder

`guru.nicks.commons.auth.jwt.CompositeJwtDecoder` — module `commons-rest-security`.

A `JwtDecoder` that chains several decoders and returns the first successful result — one decoder per signing key / auth provider. Use it when tokens from multiple sources (JWKS endpoints, local PEM keys) must be verified by one resource server, with a performance boost: the decoder that last succeeded is tried first next time.

## Overview

- Built from a `Map<String, JwtDecoder>` (decoder ID → decoder); IDs are step names seen in trace logs (typically key IDs such as `JWT-providerId1`).
- Chain of Responsibility (extends the `ChainOfResponsibility` pattern class): each step catches **all** exceptions from its decoder and returns `null`, so the next decoder is tried.
- On first success the winning decoder index is remembered (`AtomicInteger`) and subsequent `decode(String)` calls iterate starting from it (`ThreadSafeListOffsetIterator`), then roll over the list end.
- `atLeastOneKeyExpired()` checks the optional `expirationDate` passed to the constructor; once expired, `decode(String)` throws immediately without trying any decoder.
- Throws `JwtValidationException` (error code `invalid_token`) for blank tokens, an expired chain, or when all decoders fail.
- Exposes `getJwtDecoders()` and `getExpirationDate()`.

## Quick Start

```java
import guru.nicks.commons.auth.jwt.CompositeJwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.Map;

JwtDecoder keycloakDecoder = /* e.g. JwkUtils.createJwtDecoder(publicKey) */;
JwtDecoder localDecoder = /* decoder for a locally stored RSA key */;

CompositeJwtDecoder decoder = new CompositeJwtDecoder(
        Map.of(
                "JWT-keycloak1", keycloakDecoder,
                "JWT-local1", localDecoder),
        Instant.now().plus(Duration.ofHours(1)));  // null = never expires

Jwt jwt = decoder.decode("eyJraWQi...");
```

## Examples

### Decoding and chain expiry

```java
import guru.nicks.commons.auth.jwt.CompositeJwtDecoder;
import org.springframework.security.oauth2.jwt.Jwt;

CompositeJwtDecoder decoder = new CompositeJwtDecoder(decoderById, expirationDate);

if (decoder.atLeastOneKeyExpired()) {
    // rebuild the decoder chain first (SelfRefreshingCompositeJwtDecoder automates this)
    throw new IllegalStateException("JWT keychain expired, refresh it before decoding");
}

Jwt jwt = decoder.decode(token);
decoder.getJwtDecoders();       // decoders in insertion order
decoder.getExpirationDate();    // may be null (chain never expires)
```

### Priority decoder in action

The first successful decode pins that decoder as "try-first"; the info is logged (`Marked decoder '...' as try-first to speed up performance`). With decoders ordered `[A, B]` and `B` winning the first call, later calls try `B` first, then `A`:

```java
import guru.nicks.commons.auth.jwt.CompositeJwtDecoder;
import org.springframework.security.oauth2.jwt.Jwt;

decoder.decode(tokenFromProviderB);  // B succeeds -> B becomes the priority decoder
decoder.decode(tokenFromProviderB);  // B tried first, succeeds immediately
```

## Notes

- **Blank token handling:** a blank token throws `JwtValidationException` right away — no decoder is invoked.
- **Expired chain handling:** `decode(String)` logs an error (`Expired JWT validation chain should not be called, it should be refreshed first`) and throws instead of silently failing per key; the chain is expected to be rebuilt (see `SelfRefreshingCompositeJwtDecoder`).
- **No result caching:** each call decodes anew — JWTs expire, and there is no safe cache key (checksums may collide, tokens as keys are insecure).
- Individual step failures are logged at `trace` level only (decoder name + exception message) — chain-level failures surface as `JwtValidationException`.
- Duplicate decoder IDs in the map are impossible (`Map` keys are unique), but `null` keys/values are rejected at construction.

## See Also

- [SelfRefreshingCompositeJwtDecoder](SelfRefreshingCompositeJwtDecoder.md) — wraps this class with preemptive JWKS/PEM refresh
- [RestrictJwtAudienceStep](pipeline/RestrictJwtAudienceStep.md) — post-decoding audience check
- [Module README](../../../../../../README.md)
- Cucumber tests: [CompositeJwtDecoder.feature](../../../../../../src/test/resources/cucumber/CompositeJwtDecoder.feature)
