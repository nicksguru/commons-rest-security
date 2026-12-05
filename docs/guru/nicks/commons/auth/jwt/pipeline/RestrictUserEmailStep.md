# RestrictUserEmailStep

`guru.nicks.commons.auth.jwt.pipeline.RestrictUserEmailStep` — module `commons-rest-security`.

Abstract JWT pipeline step that checks the user email (extracted by your subclass) against a list of allowed regex patterns, throwing `EmailNotAllowedException` on no match. Use it to whitelist, say, corporate addresses only. A null/empty pattern list means **no emails are allowed at all**.

## Overview

- Constructor `RestrictUserEmailStep(@Nullable Collection<String> allowedEmailPatterns)`:
  - blank patterns are ignored, order is retained (`LinkedHashSet`), the set is unmodifiable;
  - patterns are compiled to `Pattern.asPredicate()` and OR-combined into `isEmailAllowed`.
- Matching is **partial** (`Matcher#find()` semantics): `^`/`$` anchors are optional but recommended for accuracy.
- `apply(Jwt, T)` delegates to `checkUserEmail(T)` and returns the principal unchanged.
- Rejection cases: empty pattern list (nothing is allowed), or email matching none of the patterns → `EmailNotAllowedException`.
- Subclasses implement `protected abstract String getUserEmail(T userPrincipal)` (may return `null`; `null` is checked as empty string).
- Exposes `getAllowedEmailPatterns()` and `isEmailAllowed` via `protected` getters (useful for debugging).

## Quick Start

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.RestrictUserEmailStep;

import java.util.List;

RestrictUserEmailStep<CommonsUserPrincipal<AppRole>> restrictEmail =
        new RestrictUserEmailStep<>(List.of("^.*@example\\.com$")) {
            @Override
            protected String getUserEmail(CommonsUserPrincipal<AppRole> principal) {
                return principal.getEmail();
            }
        };

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline =
        new JwtAuthPipeline<>(List.of(new RejectUnsignedJwtStep<>(), restrictEmail));
```

## Examples

### Corporate-email whitelist

```java
import guru.nicks.commons.auth.jwt.pipeline.RestrictUserEmailStep;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.List;

public class CorporateEmailStep extends RestrictUserEmailStep<CommonsUserPrincipal<AppRole>> {

    public CorporateEmailStep() {
        super(List.of(
                "^.*@example\\.com$",   // anchored pattern
                "admin@"));             // partial match: any address starting with 'admin@'
    }

    @Override
    protected String getUserEmail(CommonsUserPrincipal<AppRole> principal) {
        return principal.getEmail();
    }
}
// john@example.com  -> allowed
// admin@anywhere.io -> allowed (partial match)
// john@other.org    -> EmailNotAllowedException
// no email in JWT   -> EmailNotAllowedException (null treated as empty string)
```

### Deny all emails

```java
import guru.nicks.commons.auth.jwt.pipeline.RestrictUserEmailStep;

import java.util.Collections;

// null or empty list: nothing is allowed, every token is rejected with EmailNotAllowedException
RestrictUserEmailStep<CommonsUserPrincipal<AppRole>> step =
        new RestrictUserEmailStep<>(Collections.emptyList()) {
            @Override
            protected String getUserEmail(CommonsUserPrincipal<AppRole> principal) {
                return principal.getEmail();
            }
        };
```

## Notes

- Patterns are regexes, not globs — `@example.com` matches `evil@example.com.attacker.io` because matching is partial; anchor patterns with `^...$` for precision.
- Failed checks log at `debug` level (`User email address matches none of [...]`), deliberately **not** at error level, so log monitors don't treat rejected logins as app errors.
- The step runs after a principal-carrying step (or your `getUserEmail` must tolerate `null` principal — it receives whatever the pipeline has produced so far).
- `EmailNotAllowedException` is wrapped into `InsufficientAuthenticationException` by `JwtAuthPipeline.apply(Jwt)`.

## See Also

- [JwtAuthPipeline](JwtAuthPipeline.md) — pipeline assembly
- [RestrictUsernameStep](RestrictUsernameStep.md) — username deny-list counterpart
- [RestrictUserRolesStep](RestrictUserRolesStep.md) — role deny-list counterpart
- [Module README](../../../../../../../README.md)
- Cucumber tests: [RestrictUserEmail.feature](../../../../../../../src/test/resources/cucumber/RestrictUserEmail.feature)
