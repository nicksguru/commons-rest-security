# OpenIdUserProfile

`guru.nicks.commons.auth.domain.OpenIdUserProfile` — module `commons-rest-security`.

Interface for the OpenID Connect part of a user profile — the subset of standard claims typically stored in a JWT by auth providers. Use it to decouple business code from the concrete principal class, and to compute a stable checksum over exactly those OpenID fields (via `reduceToBareOpenIdUserProfile()`).

## Overview

- Generic over the role type: `OpenIdUserProfile<R extends Comparable<R>>`; extends `OpenIdConnectData`.
- Adds `getRoles()` (a local, non-OpenID field) on top of the standard claim getters inherited from `OpenIdConnectData`: `getId()`, `getUsername()`, `getLanguageCode()`, `getEmail()`, `isEmailVerified()`, `getFirstName()`, `getLastName()`, `getFullName()`, `getPictureLink()`.
- `reduceToBareOpenIdUserProfile()` returns an `Impl<R>` containing **only** interface fields — used to limit JSON serialization and checksum computation to the OpenID subset.
- `Impl` is Lombok `@Value` + `@Builder(toBuilder = true)`, final by design so no extra fields ever appear in the JSON that feeds checksum computation.
- Roles are sorted (stored as an immutable `SortedSet<R>`, `null` becomes an empty set) to guarantee a consistent order for checksum computation.
- `Impl.computeChecksum()` delegates to `ChecksumUtils.computeJsonChecksum(Object)`.

## Quick Start

```java
import guru.nicks.commons.auth.domain.OpenIdUserProfile;

import java.util.List;

OpenIdUserProfile.Impl<AppRole> profile = OpenIdUserProfile.Impl.<AppRole>builder()
        .id("0b0e-...-uuid-like-string")
        .username("johndoe")
        .languageCode("en")
        .email("john@example.com")
        .emailVerified(true)
        .firstName("John")
        .lastName("Doe")
        .fullName("John Doe")
        .pictureLink("https://cdn.example.com/avatar/johndoe.png")
        .roles(List.of(AppRole.ADMIN, AppRole.VIEWER))  // stored sorted: [ADMIN, VIEWER]
        .build();

profile.computeChecksum();   // stable checksum over the OpenID fields only
```

## Examples

### Reducing a bigger principal to bare OpenID fields

`CommonsUserPrincipal` implements this interface, so any principal can be reduced to the OpenID subset for checksum purposes — extra fields (password, account flags, authorities, ...) are excluded from JSON and checksum.

```java
import guru.nicks.commons.auth.domain.OpenIdUserProfile;

OpenIdUserProfile<AppRole> principal = /* e.g. a CommonsUserPrincipal */ findUser();

OpenIdUserProfile.Impl<AppRole> bare = principal.reduceToBareOpenIdUserProfile();
bare.computeChecksum();  // same input claims -> same checksum, regardless of extra fields
```

### Copy constructor also normalizes roles

```java
import guru.nicks.commons.auth.domain.OpenIdUserProfile;

OpenIdUserProfile.Impl<AppRole> copy = new OpenIdUserProfile.Impl<>(principal);
copy.getRoles();  // SortedSet, unmodifiable, sorted, never null
```

### Builder-level role sorting

The custom `ImplBuilder.roles(Collection<R>)` overrides the Lombok-generated method and sorts roles before storing:

```java
import guru.nicks.commons.auth.domain.OpenIdUserProfile;

import java.util.List;

OpenIdUserProfile.Impl<AppRole> profile = OpenIdUserProfile.Impl.<AppRole>builder()
        .username("jane")
        .roles(List.of(AppRole.VIEWER, AppRole.ADMIN))
        .build();
profile.getRoles();  // [ADMIN, VIEWER]
```

## Notes

- `Impl` **must stay final**: its JSON representation is the checksum source, and any subclass field would silently change checksums.
- The `Impl` all-args constructor is annotated with the nested `@Default` annotation (in lieu of Lombok, which crashes the Javadoc plugin here) so MapStruct prefers it over the copy constructor.
- `null` roles are normalized to an empty sorted set in both constructors and the builder — `getRoles()` never returns `null`.
- This interface is generic over `R extends Comparable<R>`; `CommonsUserPrincipal` narrows it to role enums.

## See Also

- [CommonsUserPrincipal](CommonsUserPrincipal.md) — the principal class implementing this interface
- [OAuth2Provider](OAuth2Provider.md) — provider description for foreign JWTs
- [Module README](../../../../../../README.md)
- Cucumber tests: [OpenIdUserProfile.feature](../../../../../../src/test/resources/cucumber/OpenIdUserProfile.feature)
