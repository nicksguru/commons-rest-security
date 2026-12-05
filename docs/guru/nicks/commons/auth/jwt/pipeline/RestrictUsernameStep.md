# RestrictUsernameStep

`guru.nicks.commons.auth.jwt.pipeline.RestrictUsernameStep` — module `commons-rest-security`.

Abstract JWT pipeline step that checks the username (extracted by your subclass) against a **deny-list**, throwing `UserAccountDisabledException` when it matches. Use it to ban specific accounts (service accounts, resigned employees, test users) from authenticating via JWT.

## Overview

- Constructor `RestrictUsernameStep(@Nullable Collection<String> forbiddenUsernames)`:
  - blank entries are ignored; the set is stored as an immutable sorted `ImmutableSortedSet`;
  - an empty/null list means **no restriction** (all usernames allowed).
- Comparison is **case-insensitive** (`username::equalsIgnoreCase`) against each forbidden entry.
- A blank username in the principal triggers `UserAccountDisabledException("Missing username")`.
- `apply(Jwt, T)` delegates to the username check and returns the principal unchanged.
- Subclasses implement `protected abstract String getUsername(T userPrincipal)` (may return `null`, treated as blank → rejected when a deny-list is configured).

## Quick Start

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.RestrictUsernameStep;

import java.util.List;
import java.util.Set;

RestrictUsernameStep<CommonsUserPrincipal<AppRole>> restrictUsername =
        new RestrictUsernameStep<>(Set.of("anonymous", "root")) {
            @Override
            protected String getUsername(CommonsUserPrincipal<AppRole> principal) {
                return principal.getUsername();
            }
        };

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline =
        new JwtAuthPipeline<>(List.of(new RejectUnsignedJwtStep<>(), restrictUsername));
```

## Examples

### Banned account list

```java
import guru.nicks.commons.auth.jwt.pipeline.RestrictUsernameStep;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.List;

public class BannedUserStep extends RestrictUsernameStep<CommonsUserPrincipal<AppRole>> {

    public BannedUserStep() {
        super(List.of("anonymous", "service-account", "test"));
    }

    @Override
    protected String getUsername(CommonsUserPrincipal<AppRole> principal) {
        return principal.getUsername();
    }
}
// "anonymous"        -> UserAccountDisabledException
// "ANONYMOUS"        -> UserAccountDisabledException (case-insensitive)
// "john"             -> passes
// "" (blank)         -> UserAccountDisabledException("Missing username")
```

### No restriction

```java
import guru.nicks.commons.auth.jwt.pipeline.RestrictUsernameStep;

import java.util.Collections;

// empty list: all usernames allowed, username not even extracted
RestrictUsernameStep<CommonsUserPrincipal<AppRole>> step =
        new RestrictUsernameStep<>(Collections.emptyList()) {
            @Override
            protected String getUsername(CommonsUserPrincipal<AppRole> principal) {
                return principal.getUsername();
            }
        };
```

## Notes

- Failed checks log at `debug` level (`Username matches at least one of [...], rejecting username`) — not error level, so log monitors don't treat rejected logins as app failures.
- The deny-list is exact-value, not pattern-based; for pattern logic see `RestrictUserEmailStep` (allow-list regexes).
- Place the step after a principal-producing step, or make `getUsername` tolerate `null` principal.
- `UserAccountDisabledException` is wrapped into `InsufficientAuthenticationException` by `JwtAuthPipeline.apply(Jwt)`.

## See Also

- [JwtAuthPipeline](JwtAuthPipeline.md) — pipeline assembly
- [RestrictUserEmailStep](RestrictUserEmailStep.md) — email allow-list counterpart
- [RestrictUserRolesStep](RestrictUserRolesStep.md) — role deny-list counterpart
- [Module README](../../../../../../../README.md)
- Cucumber tests: [RestrictUsername.feature](../../../../../../../src/test/resources/cucumber/RestrictUsername.feature)
