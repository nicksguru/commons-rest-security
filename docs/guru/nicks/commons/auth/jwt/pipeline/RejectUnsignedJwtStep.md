# RejectUnsignedJwtStep

`guru.nicks.commons.auth.jwt.pipeline.RejectUnsignedJwtStep` — module `commons-rest-security`.

JWT pipeline step that rejects tokens without a signature: it checks the `alg` header and throws `BadJwtException` when it is missing, blank or equals `none`. This defends against the well-known "unsigned JWT" attack vector (`alg: none`).

## Overview

- No constructor arguments; stateless; generic over `T`.
- Reads the `alg` header; a missing header is treated as `none` ("no signature" per RFC).
- Throws `BadJwtException("Unencrypted JWT not allowed")` for blank or `none` algorithms (case-insensitive).
- Must be the **very first step** of the pipeline, so unsigned JWTs are never analyzed by any other step.
- Needs no principal — `userPrincipal` may be `null` and is returned unchanged on success.

## Quick Start

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.RejectUnsignedJwtStep;

import java.util.List;

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline = new JwtAuthPipeline<>(List.of(
        new RejectUnsignedJwtStep<>(),   // always first
        /* other steps */));
```

## Examples

### First step of a full pipeline

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.RejectUnsignedJwtStep;
import guru.nicks.commons.auth.jwt.pipeline.RestrictJwtAudienceStep;
import guru.nicks.commons.auth.jwt.pipeline.RejectBlockedJwtStep;

import java.util.List;
import java.util.Set;

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline = new JwtAuthPipeline<>(List.of(
        new RejectUnsignedJwtStep<>(),
        new RestrictJwtAudienceStep<>(Set.of("my-client-id")),
        new RejectBlockedJwtStep<>(blocklistService::isBlocked),
        new BuildPrincipalStep()));
```

### What triggers rejection

```java
import guru.nicks.commons.auth.jwt.pipeline.RejectUnsignedJwtStep;
import org.springframework.security.oauth2.jwt.Jwt;

RejectUnsignedJwtStep<CommonsUserPrincipal<AppRole>> step = new RejectUnsignedJwtStep<>();

// JWT with header {"alg":"none"} -> BadJwtException("Unencrypted JWT not allowed")
// JWT with header {"alg":"NONE"} -> BadJwtException (case-insensitive check)
// JWT with no 'alg' header       -> BadJwtException (missing header == 'none')
// JWT with header {"alg":"RS256"} -> passes, principal returned unchanged
step.apply(jwt, null);
```

## Notes

- The step intentionally checks `equalsIgnoreCase("none")` and blank values — a blank `alg` would otherwise pass through to signature verification, which treats it as no signature.
- This is a sanity check *on top of* the `JwtDecoder`: a properly configured decoder (e.g. `CompositeJwtDecoder` behind `SelfRefreshingCompositeJwtDecoder`) already fails unsigned tokens, but this step guarantees they are never even inspected by later steps.
- Exceptions thrown here are wrapped in `InsufficientAuthenticationException` by `JwtAuthPipeline.apply(Jwt)` and rendered by the `AuthenticationEntryPoint`.

## See Also

- [JwtAuthPipeline](JwtAuthPipeline.md) — pipeline assembly
- [RejectBlockedJwtStep](RejectBlockedJwtStep.md) — the usual second step
- [Module README](../../../../../../../README.md)
- Cucumber tests: [RejectUnsignedJwt.feature](../../../../../../../src/test/resources/cucumber/RejectUnsignedJwt.feature)
