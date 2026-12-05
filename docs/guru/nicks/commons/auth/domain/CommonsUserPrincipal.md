# CommonsUserPrincipal

`guru.nicks.commons.auth.domain.CommonsUserPrincipal` — module `commons-rest-security`.

The application-wide authenticated-user object: a single immutable class that merges Spring Security's `UserDetails`, OAuth2's `OAuth2AuthenticatedPrincipal` and OpenID Connect profile data (see `OpenIdUserProfile`). Reach for it when your JWT-to-principal pipeline (see `JwtAuthPipeline`) needs to produce one principal type that works for both Basic Auth and OAuth2 resource-server flows.

## Overview

- Generic over the application's role enum: `CommonsUserPrincipal<R extends Enum<R>>`; roles live in a sorted, immutable `SortedSet<R>`.
- Granted authorities are derived automatically from roles (`roles(...)` builds them via `AuthorityUtils.createAuthorityList(...)` of the role enum names) — no need to set both.
- Implements `OAuth2AuthenticatedPrincipal` (`getName()`, `getAttributes()`, `getAuthorities()`) and `UserDetails` (`isAccountNonExpired()`, `isEnabled()`, `getPassword()`, ...), plus `CredentialsContainer.eraseCredentials()`.
- `jwtProvider` marks a "foreign" JWT: `isForeignJwt()` returns `true` when the user was authenticated by an external provider (`null` for local users).
- Lombok `@SuperBuilder(toBuilder = true)` — builder collects nothing by accident: `roles`/`authorities`/`attributes` default to empty immutable collections and are made immutable on set.
- Equality (`@EqualsAndHashCode`) and `toString()`: username only (password is excluded from `toString()` and erasable).

## Quick Start

```java
import guru.nicks.commons.auth.domain.CommonsUserPrincipal;

import java.util.EnumSet;
import java.util.Map;

CommonsUserPrincipal<AppRole> principal = CommonsUserPrincipal.<AppRole>builder()
        .id("0b0e-...-uuid-like-string")     // user ID (e.g. UUID in string form)
        .username("johndoe")                 // must not be blank
        .email("john@example.com")
        .emailVerified(true)
        .firstName("John")
        .lastName("Doe")
        .fullName("John Doe")
        .languageCode("en")                  // 2-letter ISO code
        .roles(EnumSet.of(AppRole.ADMIN))    // sorted; authorities derived from role names
        .attributes(Map.of("sub", "0b0e-...-uuid-like-string"))  // e.g. JWT claims
        .build();

principal.getAuthorities();  // one authority per role name
principal.isForeignJwt();    // false - jwtProvider not set
```

## Examples

### Roles drive authorities

`roles(Collection<R>)` sorts the roles for predictable iteration order (a passed `SortedSet` is kept as-is, any other collection is copied into a `TreeSet`) and derives authorities from `R#name()` sorted by name. Calling `authorities(...)` by hand is rarely needed — it exists mainly for `toBuilder()`.

```java
import guru.nicks.commons.auth.domain.CommonsUserPrincipal;

import java.util.List;

CommonsUserPrincipal<AppRole> principal = CommonsUserPrincipal.<AppRole>builder()
        .username("jane")
        .roles(List.of(AppRole.VIEWER, AppRole.ADMIN))  // order does not matter, will be sorted
        .build();

principal.getRoles();        // [ADMIN, VIEWER]  (sorted)
principal.getAuthorities();  // [ADMIN, VIEWER]  (role names, sorted by name)
```

### Account flags are restrictive by default

`accountNonExpired`, `accountNonLocked`, `credentialsNonExpired` and `enabled` are `@Builder.Default` fields initialized to `false` — i.e. an account built without setting them is expired/locked/disabled from Spring Security's point of view. Set explicitly for an active user:

```java
import guru.nicks.commons.auth.domain.CommonsUserPrincipal;

CommonsUserPrincipal<AppRole> principal = CommonsUserPrincipal.<AppRole>builder()
        .username("johndoe")
        .accountNonExpired(true)
        .accountNonLocked(true)
        .credentialsNonExpired(true)
        .enabled(true)
        .build();
```

### Erasing credentials

The only mutable field is `password` (`null` builder value is converted to an empty string to follow `UserDetails` behavior). `eraseCredentials()` nulls it, per the `CredentialsContainer` contract; `toString()` never prints it.

```java
import guru.nicks.commons.auth.domain.CommonsUserPrincipal;

principal.eraseCredentials();
// principal.getPassword() -> null
```

### Foreign JWT marker

```java
import guru.nicks.commons.auth.domain.CommonsUserPrincipal;

CommonsUserPrincipal<AppRole> local = CommonsUserPrincipal.<AppRole>builder()
        .username("local-user")
        .build();
// local.isForeignJwt() -> false

CommonsUserPrincipal<AppRole> foreign = local.toBuilder()
        .jwtProvider(someJwtProvider)   // e.g. the OAuth2 provider that issued the token
        .build();
// foreign.isForeignJwt() -> true
```

## Notes

- **Equality is username-only**, replicating Spring's `UserDetails` `User` class — two principals with different roles/emails but the same username are equal. Do not use instances as map keys when per-user attributes matter.
- `getName()` (OAuth2 contract) delegates to `getUsername()`.
- `attributes` is stored unmodifiable; `roles` unmodifiable-sorted; `authorities` unmodifiable — mutation attempts throw `UnsupportedOperationException`.
- Fields defaults: builder never leaves the collections `null` (constructor pre-fills empty collections), so `getAttributes()` / `getRoles()` / `getAuthorities()` are always safe to call.
- `@FieldNameConstants` generates a `Fields` holder (`CommonsUserPrincipal.Fields.username`, ...) usable for property-name references.

## See Also

- [OpenIdUserProfile](OpenIdUserProfile.md) — the OpenID-claims subset this class extends
- [OAuth2Provider](OAuth2Provider.md) — description of the auth provider that issued a foreign JWT
- [JwtAuthPipeline](../jwt/pipeline/JwtAuthPipeline.md) — the pipeline that typically outputs this principal
- [Module README](../../../../../../README.md)
- Cucumber tests: [CommonsUserPrincipal.feature](../../../../../../src/test/resources/cucumber/CommonsUserPrincipal.feature)
