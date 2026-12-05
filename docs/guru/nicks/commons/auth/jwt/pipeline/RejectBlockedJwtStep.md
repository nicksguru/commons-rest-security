# RejectBlockedJwtStep

`guru.nicks.commons.auth.jwt.pipeline.RejectBlockedJwtStep` — module `commons-rest-security`.

JWT pipeline step that rejects blocked (revoked / deny-listed) tokens by throwing `AuthTokenBlockedException`. Add it to a `JwtAuthPipeline` when your application maintains a token blocklist (e.g. tokens issued before a key rotation or reported as compromised).

## Overview

- Constructor takes a `Predicate<Jwt>` (`isBlockedToken`) that receives the JWT and returns `true` if it must be rejected; `null` is rejected by Lombok.
- On match, throws `AuthTokenBlockedException`; otherwise passes the incoming `userPrincipal` through unchanged.
- Needs no principal of its own — generic over `T`, and `userPrincipal` may be `null` at this stage.
- Extends `JwtAuthPipeline.Step<T>`; any exception it throws is wrapped into `InsufficientAuthenticationException` by `JwtAuthPipeline.apply(Jwt)` and routed to the `AuthenticationEntryPoint`.

## Quick Start

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.RejectBlockedJwtStep;
import guru.nicks.commons.auth.jwt.pipeline.RejectUnsignedJwtStep;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.List;

RejectBlockedJwtStep<CommonsUserPrincipal<AppRole>> rejectBlocked =
        new RejectBlockedJwtStep<>(jwt -> tokenBlocklist.contains(jwt.getId()));  // 'jti' claim

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline = new JwtAuthPipeline<>(List.of(
        new RejectUnsignedJwtStep<>(),
        rejectBlocked));
```

## Examples

### Block by token ID or subject

The predicate decides the blocking strategy — it receives the whole `Jwt`, so any claim can be inspected:

```java
import guru.nicks.commons.auth.jwt.pipeline.RejectBlockedJwtStep;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Set;

Set<String> blockedJwtIds = loadBlockedJwtIds();

RejectBlockedJwtStep<CommonsUserPrincipal<AppRole>> step =
        new RejectBlockedJwtStep<>(jwt -> blockedJwtIds.contains(jwt.getId()));
```

### Placement in the pipeline

Run it after `RejectUnsignedJwtStep` (unsigned JWTs must never be analyzed) and before steps that build or enrich the principal:

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.RejectBlockedJwtStep;
import guru.nicks.commons.auth.jwt.pipeline.RejectUnsignedJwtStep;

import java.util.List;

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline = new JwtAuthPipeline<>(List.of(
        new RejectUnsignedJwtStep<>(),
        new RejectBlockedJwtStep<>(blocklistService::isBlocked),
        new BuildPrincipalStep()));  // principal is created after the blocklist check
```

## Notes

- The thrown `AuthTokenBlockedException` (module `commons-exception` package `guru.nicks.commons.exception.auth`) carries no token details — avoid leaking them.
- The step never modifies the principal; it either throws or returns it as-is.
- `null` predicate is rejected at construction (Lombok-generated null check).

## See Also

- [JwtAuthPipeline](JwtAuthPipeline.md) — pipeline assembly and exception wrapping
- [RejectUnsignedJwtStep](RejectUnsignedJwtStep.md) — mandatory predecessor
- [Module README](../../../../../../../README.md)
- Cucumber tests: [RejectBlockedJwt.feature](../../../../../../../src/test/resources/cucumber/RejectBlockedJwt.feature)
