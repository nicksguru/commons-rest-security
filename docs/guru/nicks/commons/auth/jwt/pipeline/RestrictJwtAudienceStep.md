# RestrictJwtAudienceStep

`guru.nicks.commons.auth.jwt.pipeline.RestrictJwtAudienceStep` — module `commons-rest-security`.

JWT pipeline step that restricts the AZP/AUD claims to an allow-list, throwing `BadJwtException("JWT audience not accepted")` when the token was issued for another application. Mandatory when an auth provider signs tokens for several apps with the same key (e.g. Google) — signature validity alone would let foreign tokens in.

## Overview

- Constructor takes `Set<String> onlyJwtAudience`; Lombok `@RequiredArgsConstructor`.
- The allowed set is matched against the AZP claim, falling back to AUD when AZP is empty (claim extraction via `JwtUtils.retrieveAzpOrAud(Jwt)`).
- An **empty/null** allowed set means *any* audience is accepted — the step is a no-op then.
- Acceptance is "at least one intersection": `CollectionUtils.containsAny(audience, onlyJwtAudience)`.
- Needs no principal — generic over `T`, `userPrincipal` may be `null` and is returned unchanged.

## Quick Start

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.RestrictJwtAudienceStep;
import guru.nicks.commons.auth.jwt.pipeline.RejectUnsignedJwtStep;

import java.util.List;
import java.util.Set;

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline = new JwtAuthPipeline<>(List.of(
        new RejectUnsignedJwtStep<>(),
        new RestrictJwtAudienceStep<>(Set.of("my-client-id"))));
```

## Examples

### Multiple accepted audiences

```java
import guru.nicks.commons.auth.jwt.pipeline.RestrictJwtAudienceStep;

import java.util.Set;

RestrictJwtAudienceStep<CommonsUserPrincipal<AppRole>> step = new RestrictJwtAudienceStep<>(
        Set.of("web-app", "mobile-app"));

// JWT with azp="web-app"                     -> passes
// JWT with aud=["other-app", "mobile-app"]   -> passes (contains any)
// JWT with azp="unknown-app", aud=[...]      -> BadJwtException("JWT audience not accepted")
```

### Disable the check

```java
import guru.nicks.commons.auth.jwt.pipeline.RestrictJwtAudienceStep;

import java.util.Collections;

// empty set = any audience is allowed
RestrictJwtAudienceStep<CommonsUserPrincipal<AppRole>> step =
        new RestrictJwtAudienceStep<>(Collections.emptySet());
```

## Notes

- Check order: AZP (`authorized_party`) first; only if AZP is absent/empty is the AUD claim used. A token whose AZP names a foreign client is rejected even if its AUD list contains your client ID.
- The allowed set is used as configured (no normalization); keep values consistent with what the provider puts into AZP/AUD.
- This step does not create or require a user principal — place it before the step that builds the principal.
- Rejections surface as `BadJwtException`, wrapped into `InsufficientAuthenticationException` by `JwtAuthPipeline.apply(Jwt)`.

## See Also

- [JwtAuthPipeline](JwtAuthPipeline.md) — pipeline assembly
- [RejectUnsignedJwtStep](RejectUnsignedJwtStep.md) — mandatory first step
- [CompositeJwtDecoder](../CompositeJwtDecoder.md) — signature/expiration happen before this step
- [Module README](../../../../../../../README.md)
- Cucumber tests: [RestrictJwtAudience.feature](../../../../../../../src/test/resources/cucumber/RestrictJwtAudience.feature)
