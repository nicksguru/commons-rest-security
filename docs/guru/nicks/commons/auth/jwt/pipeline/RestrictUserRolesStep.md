# RestrictUserRolesStep

`guru.nicks.commons.auth.jwt.pipeline.RestrictUserRolesStep` — module `commons-rest-security`.

Abstract JWT pipeline step that checks the user roles (extracted by your subclass) against a **deny-list**, throwing `UserAccountDisabledException` when any forbidden role is present. Use it to keep users with sensitive/retired roles out of your application regardless of valid credentials.

## Overview

- Two type parameters: `RestrictUserRolesStep<T, R>` — `T` is the principal type, `R` the role type (no bounds, any object works as role).
- Constructor `RestrictUserRolesStep(@Nullable Collection<R> forbiddenRoles)` keeps insertion order in a `LinkedHashSet`; a null/empty collection means **no restriction**.
- Rejection is intersection-based: `SetUtils.intersection(forbiddenRoles, roles)` non-empty → `UserAccountDisabledException`.
- If the user has **no roles at all** (empty/null set from `getUserRoles`), the step passes — nothing to intersect.
- `apply(Jwt, T)` delegates to the role check and returns the principal unchanged.
- Subclasses implement `protected abstract Set<R> getUserRoles(T userPrincipal)` (may return `null`).

## Quick Start

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.RestrictUserRolesStep;

import java.util.List;
import java.util.Set;

RestrictUserRolesStep<CommonsUserPrincipal<AppRole>, AppRole> restrictRoles =
        new RestrictUserRolesStep<>(Set.of(AppRole.SUPERADMIN, AppRole.DELETED)) {
            @Override
            protected Set<AppRole> getUserRoles(CommonsUserPrincipal<AppRole> principal) {
                return principal.getRoles();
            }
        };

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline =
        new JwtAuthPipeline<>(List.of(new RejectUnsignedJwtStep<>(), restrictRoles));
```

## Examples

### Forbidden roles

```java
import guru.nicks.commons.auth.jwt.pipeline.RestrictUserRolesStep;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Set;

public class NoSuperadminStep extends RestrictUserRolesStep<CommonsUserPrincipal<AppRole>, AppRole> {

    public NoSuperadminStep() {
        super(Set.of(AppRole.SUPERADMIN));
    }

    @Override
    protected Set<AppRole> getUserRoles(CommonsUserPrincipal<AppRole> principal) {
        return principal.getRoles();
    }
}
// roles=[USER]                  -> passes
// roles=[USER, SUPERADMIN]      -> UserAccountDisabledException (one match is enough)
// roles=[] or null              -> passes (no roles to intersect)
```

### No restriction

```java
import guru.nicks.commons.auth.jwt.pipeline.RestrictUserRolesStep;

import java.util.Collections;

// empty forbidden set: all roles allowed, roles not even extracted
RestrictUserRolesStep<CommonsUserPrincipal<AppRole>, AppRole> step =
        new RestrictUserRolesStep<>(Collections.emptySet()) {
            @Override
            protected Set<AppRole> getUserRoles(CommonsUserPrincipal<AppRole> principal) {
                return principal.getRoles();
            }
        };
```

## Notes

- This is a deny-list of roles, complementary to `HttpSecurityConfigurer` endpoint rules (which are allow-lists per URL) — a user passing this step may still lack authority for specific endpoints.
- Failed checks log at `debug` level (`Role matches at least one of [...], rejecting role`), not error level.
- Role equality uses the element type's `equals`/`hashCode` — enums compare by identity, which is what you want here.
- `UserAccountDisabledException` is wrapped into `InsufficientAuthenticationException` by `JwtAuthPipeline.apply(Jwt)`.

## See Also

- [JwtAuthPipeline](JwtAuthPipeline.md) — pipeline assembly
- [RestrictUsernameStep](RestrictUsernameStep.md) — username deny-list counterpart
- [RestrictUserEmailStep](RestrictUserEmailStep.md) — email allow-list counterpart
- [HttpSecurityConfigurer](../../../security/HttpSecurityConfigurer.md) — endpoint-level authority rules
- [Module README](../../../../../../../README.md)
