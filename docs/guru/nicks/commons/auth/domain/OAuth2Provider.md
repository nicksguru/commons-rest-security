# OAuth2Provider

`guru.nicks.commons.auth.domain.OAuth2Provider` — module `commons-rest-security`.

Immutable value object describing one OAuth2 / OpenID Connect auth provider: its ID plus the URLs and client credentials used to accept or issue JWTs. Use it to configure which providers your application trusts (via JWKS URLs) and which provider signs your internal service-to-service tokens (see `JwtGeneratorServiceImpl`).

## Overview

- Lombok `@Value` bean: `getId()`, `getJwksUrl()`, `getTokenUrl()`, `getClientId()`, `getClientSecret()`; `@Builder(toBuilder = true)` for construction.
- `jwksUrl` = `null` means JWT tokens are **not accepted** from this provider.
- `tokenUrl` = `null` means JWT tokens are **not generated**, only verified.
- `clientSecret` is excluded from `toString()` (Lombok `@ToString.Exclude`) so credentials never leak into logs.
- `INTERNAL_PROVIDER_ID` (`"internal"`) is the provider ID reserved for the internal service-to-service JWT issuer.
- `@FieldNameConstants` generates the `OAuth2Provider.Fields` holder (`OAuth2Provider.Fields.clientId`, ...) used for property-name references.

## Quick Start

```java
import guru.nicks.commons.auth.domain.OAuth2Provider;

OAuth2Provider provider = OAuth2Provider.builder()
        .id("keycloak")                                   // provider ID, used as JWKS key prefix
        .jwksUrl("https://auth.example.com/protocol/openid-connect/certs")  // accept JWTs
        .tokenUrl("https://auth.example.com/protocol/openid-connect/token") // issue JWTs
        .clientId("my-app")
        .clientSecret("s3cr3t")                           // never rendered by toString()
        .build();

provider.getId();          // "keycloak"
provider.getJwksUrl();     // "https://auth.example.com/protocol/openid-connect/certs"
```

## Examples

### Verify-only provider (no token generation)

```java
import guru.nicks.commons.auth.domain.OAuth2Provider;

// tokenUrl omitted (null) - tokens are verified, never generated for this provider
OAuth2Provider google = OAuth2Provider.builder()
        .id("google")
        .jwksUrl("https://www.googleapis.com/oauth2/v3/certs")
        .clientId("my-app.apps.googleusercontent.com")
        .clientSecret("s3cr3t")
        .build();
```

### Internal provider for service-to-service JWTs

```java
import guru.nicks.commons.auth.domain.OAuth2Provider;

// this provider is the one JwtGeneratorServiceImpl validates clients against
OAuth2Provider internal = OAuth2Provider.builder()
        .id(OAuth2Provider.INTERNAL_PROVIDER_ID)   // "internal"
        .jwksUrl(null)                             // JWTs of other services are not accepted here
        .tokenUrl("https://internal.example.com/oauth2/token")
        .clientId("order-service")
        .clientSecret("s3cr3t")
        .build();
```

### Deriving a modified copy

```java
import guru.nicks.commons.auth.domain.OAuth2Provider;

OAuth2Provider rotated = provider.toBuilder()
        .clientSecret("new-s3cr3t")
        .build();
```

## Notes

- The class is `@NonFinal` (subclassable), but all fields stay immutable after construction.
- Validation of `tokenUrl` / `clientId` / `clientSecret` is not done here — it happens where the provider is consumed (e.g. the `JwtGeneratorServiceImpl` constructor rejects blank values).
- There is no Cucumber feature file for this class; it is exercised through `JwtGeneratorServiceImpl` tests.

## See Also

- [JwtGeneratorServiceImpl](../impl/JwtGeneratorServiceImpl.md) — consumes this provider to issue internal JWTs
- [CommonsUserPrincipal](CommonsUserPrincipal.md) — carries `jwtProvider` metadata about a foreign JWT
- [Module README](../../../../../../README.md)
