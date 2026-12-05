# JwtAuthPipeline

`guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline` — module `commons-rest-security`.

A `Pipeline` that takes a decoded `Jwt` and produces the application's user principal of type `T` by running a sequence of `JwtAuthPipeline.Step`s (signature checks, audience/email/username/role restrictions, ...). Use it inside a `Converter<Jwt, AbstractAuthenticationToken>` wired into `HttpSecurityConfigurer.withJwtAuthentication(...)`.

## Overview

- `JwtAuthPipeline(Collection<? extends Step<T>> steps)` — step order matters, e.g. `RejectUnsignedJwtStep` must be first.
- `apply(Jwt)` (accepts `null` JWT) returns a `PipelineState<Jwt, T>` whose `getOutput()` is the principal produced by the steps.
- Any exception thrown by a step is caught, logged as a **warning** (`Authentication failed: '...' at <first stack frame>`) and rethrown wrapped in `InsufficientAuthenticationException` — the only exception type Spring Security routes to the configured `AuthenticationEntryPoint`; everything else would become an uninformative HTTP 500.
- The nested abstract `JwtAuthPipeline.Step<T>` extends `PipelineStep<Jwt, T>`, so custom steps implement `T apply(Jwt jwt, T userPrincipal)` without repeating generic declarations.

## Quick Start

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipelineConverter;
import guru.nicks.commons.auth.jwt.pipeline.RejectUnsignedJwtStep;
import guru.nicks.commons.auth.jwt.pipeline.RestrictJwtAudienceStep;

import java.util.List;
import java.util.Set;

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline = new JwtAuthPipeline<>(List.of(
        new RejectUnsignedJwtStep<>(),
        new RestrictJwtAudienceStep<>(Set.of("my-client-id")),
        new RejectBlockedJwtStep<>(blockedTokenChecker),
        buildPrincipalFromJwtStep()));  // your step that creates the principal

JwtAuthPipelineConverter converter = new JwtAuthPipelineConverter(pipeline);
```

## Examples

### Composing restriction steps

Each step receives the JWT and the principal produced so far (`null` until a step creates it — the restriction steps don't need one). Steps return the (possibly unchanged) principal for the next step.

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.RejectUnsignedJwtStep;
import guru.nicks.commons.auth.jwt.pipeline.RejectBlockedJwtStep;
import guru.nicks.commons.auth.jwt.pipeline.RestrictUsernameStep;

import java.util.List;
import java.util.Set;

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline = new JwtAuthPipeline<>(List.of(
        new RejectUnsignedJwtStep<>(),                          // 1st: never analyze unsigned JWTs
        new RejectBlockedJwtStep<>(jwt -> blocklistService.isBlocked(jwt)),
        new RestrictUsernameStep<>(Set.of("anonymous", "root")) {
            @Override
            protected String getUsername(CommonsUserPrincipal<AppRole> principal) {
                return principal.getUsername();
            }
        }));
```

### Custom step

Extend `JwtAuthPipeline.Step<T>` and implement `apply`:

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import org.springframework.security.oauth2.jwt.Jwt;

public class BuildPrincipalStep extends JwtAuthPipeline.Step<CommonsUserPrincipal<AppRole>> {

    @Override
    public CommonsUserPrincipal<AppRole> apply(Jwt jwt, CommonsUserPrincipal<AppRole> userPrincipal) {
        // claim reading + principal construction; throw to reject the token
        return buildPrincipal(jwt);
    }
}
```

## Notes

- **Wrapping contract:** only `InsufficientAuthenticationException` reaches the `AuthenticationEntryPoint`; the pipeline guarantees it by wrapping *all* step exceptions (message preserved as the wrapper's message).
- Warnings, not errors, are logged for failed authentication — an invalid JWT is attacker-controlled input, not an application error, and must not alert log monitors.
- A `null` principal output from the last step is not checked here — `JwtAuthPipelineConverter.convert(Jwt)` enforces non-nullness with `IllegalArgumentException`.
- The pipeline applies to already signature-verified JWTs (Spring decodes them first, e.g. via `CompositeJwtDecoder`).

## See Also

- [RejectUnsignedJwtStep](RejectUnsignedJwtStep.md), [RejectBlockedJwtStep](RejectBlockedJwtStep.md), [RestrictJwtAudienceStep](RestrictJwtAudienceStep.md) — JWT-level checks
- [RestrictUserEmailStep](RestrictUserEmailStep.md), [RestrictUsernameStep](RestrictUsernameStep.md), [RestrictUserRolesStep](RestrictUserRolesStep.md) — principal-level checks
- [JwtAuthPipelineConverter](JwtAuthPipelineConverter.md) — Spring `Converter` wrapper
- [HttpSecurityConfigurer](../../../security/HttpSecurityConfigurer.md) — where the converter gets wired
- [Module README](../../../../../../../README.md)
