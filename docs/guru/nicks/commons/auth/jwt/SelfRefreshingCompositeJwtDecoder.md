# SelfRefreshingCompositeJwtDecoder

`guru.nicks.commons.auth.jwt.SelfRefreshingCompositeJwtDecoder` — module `commons-rest-security`.

A `JwtDecoder` that does everything `CompositeJwtDecoder` does and additionally re-downloads JWKS / re-reads PEM keys preemptively and asynchronously, with retries, before keys expire. Use it as your long-lived resource-server decoder so key rotation never causes failed requests; typically registered as a singleton bean.

## Overview

- `@Builder`-constructed from three supplier collections plus a flag:
  - `jwkSuppliers` — supply `JwkInfo` (presumably downloaded from remote JWKS endpoints), may be called periodically;
  - `rsaSuppliers` — supply `RSAPublicKey` (e.g. parsed PEM files);
  - `alerter` — `Consumer<Throwable>` invoked when all retries fail for at least one supplier;
  - `downloadJwkImmediately` — `true` warms the cache in the constructor, `false` defers the first download to the first `decode(String)` call.
- Each supplier is wrapped in a Resilience4j retry (created via `Resilience4jUtils.createDefaultRetrier(...)`; no circuit breaker — key refresh must always happen on time). Retry/error events are logged; terminal failures go to the `alerter`.
- Internally keeps a single-entry Caffeine `LoadingCache` whose value is a `CompositeJwtDecoder` rebuilt when its expiration date passes (`CompositeJwtDecoder::getExpirationDate` drives entry expiry).
- Implements `AsyncCacheRefresher<CompositeJwtDecoder>`: `createCacheRefreshFuture()` refreshes the chain, `possiblyScheduleAsyncRefresh(Instant)` schedules it slightly before key expiry on a single-threaded `ScheduledExecutorService`.
- Key IDs in the inner chain: `JWT-providerIdN` (from JWK suppliers, N = 1, 2, ... per key) and `JWT-localN` (from RSA/PEM suppliers).
- `@PreDestroy shutdown()` stops the refresher executor gracefully (5 s wait, then forced shutdown).

## Quick Start

```java
import guru.nicks.commons.auth.jwt.SelfRefreshingCompositeJwtDecoder;
import guru.nicks.commons.auth.domain.JwkInfo;

import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.List;
import java.util.function.Consumer;

SelfRefreshingCompositeJwtDecoder decoder = SelfRefreshingCompositeJwtDecoder.builder()
        .jwkSuppliers(List.of(() -> downloadJwkInfo("https://auth.example.com/certs")))
        .rsaSuppliers(List.of(() -> parsePem(localPem)))     // optional, may be empty
        .alerter(throwable -> alertingService.send(throwable))
        .downloadJwkImmediately(true)                        // warm up at startup
        .build();

// use as any JwtDecoder
decoder.decode("eyJraWQi...");
```

## Examples

### As a Spring bean

The class holds a `ScheduledExecutorService` — register it as a bean so Spring calls `@PreDestroy shutdown()`:

```java
import guru.nicks.commons.auth.jwt.SelfRefreshingCompositeJwtDecoder;
import guru.nicks.commons.auth.domain.JwkInfo;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.List;
import java.util.function.Consumer;

@Configuration
public class JwtDecoderConfig {

    @Bean
    public SelfRefreshingCompositeJwtDecoder jwtDecoder(
            Supplier<JwkInfo> jwkSupplier, Consumer<Throwable> alerter) {

        return SelfRefreshingCompositeJwtDecoder.builder()
                .jwkSuppliers(List.of(jwkSupplier))
                .rsaSuppliers(List.of())
                .alerter(alerter)
                .downloadJwkImmediately(true)
                .build();
    }
}
```

### Manual / forced refresh

```java
import guru.nicks.commons.auth.jwt.SelfRefreshingCompositeJwtDecoder;
import guru.nicks.commons.auth.jwt.CompositeJwtDecoder;

import java.util.concurrent.CompletableFuture;

SelfRefreshingCompositeJwtDecoder decoder = /* ... */;

// asynchronous rebuild of the whole key chain
CompletableFuture<CompositeJwtDecoder> refresh = decoder.createCacheRefreshFuture();

// called internally with the smallest JWK expiration date;
// public so custom refresh strategies can reuse the scheduling logic
decoder.possiblyScheduleAsyncRefresh(expirationDate);
```

### What happens on decode

```java
import guru.nicks.commons.auth.jwt.SelfRefreshingCompositeJwtDecoder;
import org.springframework.security.oauth2.jwt.Jwt;

SelfRefreshingCompositeJwtDecoder decoder = /* ... */;

// 1. Caffeine cache lookup for the single key; on miss (or expired entry)
//    loadToCache(...) re-fetches all JWKs + RSA keys (with retries),
//    computes the smallest expiration date, schedules the next async refresh
//    and builds a new CompositeJwtDecoder.
// 2. The fresh CompositeJwtDecoder decodes the token.
Jwt jwt = decoder.decode(token);
```

## Notes

- **Retry + alert semantics:** every failed fetch attempt is logged with attempt number and wait interval (`Attempt #N to obtain JWK failed (will retry in ...)`); after the last retry the alerter is invoked with the final `Throwable`. The same applies to RSA suppliers (`Attempt #N to obtain RSA key failed ...`).
- The failed URL cannot be logged because suppliers are abstract — include the URL in your supplier's own exception messages if needed.
- A decoder ID collision (`Multiple JWT decoders for the same keyId`) aborts cache loading with `IllegalStateException`.
- The refresher is a single thread; refresh work (parallel supplier calls) happens off the request path, but the very first `decode(String)` with `downloadJwkImmediately = false` blocks until keys are fetched.
- Empty supplier collections are permitted — filtered for `null` entries, then each wrapped with retry.

## See Also

- [CompositeJwtDecoder](CompositeJwtDecoder.md) — the inner, non-refreshing chain this class rebuilds
- [JwtGeneratorServiceImpl](../impl/JwtGeneratorServiceImpl.md) — the issuing side for internal JWTs
- [Module README](../../../../../../README.md)
