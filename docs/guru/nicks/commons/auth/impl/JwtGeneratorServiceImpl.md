# JwtGeneratorServiceImpl

`guru.nicks.commons.auth.impl.JwtGeneratorServiceImpl` — module `commons-rest-security`.

The out-of-the-box `JwtGeneratorService`: signs internal service-to-service JWTs with an RSA key parsed from a PEM string, validates clients via the OAuth2 *Client Credentials* grant (Basic Auth + `grant_type=client_credentials`), and mimics Keycloak's claim set for interoperability. Wire it as a bean and expose `getJwks()` so peer services can verify your tokens.

## Overview

- Constructor `JwtGeneratorServiceImpl(OAuth2Provider oauth2Provider, Duration accessTokenTtl, String pem, Collection<String> authorities)` validates everything up front:
  - `tokenUrl`, `clientId`, `clientSecret` of the provider must not be blank;
  - `accessTokenTtl` must be positive;
  - `pem` is parsed into a JWK via `JwkUtils.parsePemToJwk(...)` (also exposed through `getJwks()` as a `JWKSet`);
  - `authorities` must not be empty.
- Signing: `RSASSASigner` over the parsed RSA key; header algorithm **RS256** with the JWK's key ID.
- `generateAccessToken(String, MultiValueMap<String, String>)`:
  - parses the Basic Auth header (`AuthUtils.parseBasicAuthHeader(...)`);
  - requires `grant_type` = `client_credentials`;
  - requires client ID + secret to equal the configured provider's — any failure throws `UnauthorizedException` **without disclosing which part was wrong**.
- Issued claims (close to Keycloak, for interoperability): random `jti` (UUIDv4), `sub` = UUIDv5 of SHA-1(clientId), `azp` = clientId (no `aud` — like Keycloak's Client Credentials grant), `iat`/`exp` from the TTL, `typ` = `AuthUtils.BEARER_AUTH_TYPE`, `scope` = `roles`, `client_id`, and `resource_access` in Keycloak's format carrying the configured authorities.

## Quick Start

```java
import guru.nicks.commons.auth.domain.OAuth2Provider;
import guru.nicks.commons.auth.impl.JwtGeneratorServiceImpl;
import guru.nicks.commons.auth.service.JwtGeneratorService;

import java.time.Duration;
import java.util.List;

OAuth2Provider provider = OAuth2Provider.builder()
        .id(OAuth2Provider.INTERNAL_PROVIDER_ID)
        .tokenUrl("https://api.example.com/oauth2/token")   // must be non-blank to issue tokens
        .clientId("order-service")
        .clientSecret("s3cr3t")
        .build();

JwtGeneratorService service = new JwtGeneratorServiceImpl(
        provider,
        Duration.ofMinutes(30),                // access token TTL
        rsaPrivateKeyPem,                      // PEM string of the signing key
        List.of("ROLE_INTERNAL"));             // authorities embedded into the token
```

## Examples

### Serving a token endpoint

```java
import guru.nicks.commons.auth.service.JwtGeneratorService;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class TokenController {

    private final JwtGeneratorService jwtGeneratorService;

    public TokenController(JwtGeneratorService jwtGeneratorService) {
        this.jwtGeneratorService = jwtGeneratorService;
    }

    @PostMapping(path = "/oauth2/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public OAuth2AccessToken token(@RequestHeader("Authorization") String basicAuthHeader,
            MultiValueMap<String, String> formData) {

        return jwtGeneratorService.generateAccessToken(basicAuthHeader, formData);
    }
}
```

### Publishing the public keys

```java
import guru.nicks.commons.auth.service.JwtGeneratorService;
import com.nimbusds.jose.jwk.JWKSet;

JwtGeneratorService service = /* ... */;

JWKSet jwkSet = service.getJwks();   // public part of the PEM key, serializable to JSON
```

### What the generated token contains

```java
import guru.nicks.commons.auth.service.JwtGeneratorService;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.util.MultiValueMap;

OAuth2AccessToken token = service.generateAccessToken(basicAuthHeader, formData);
// JWT claims: { "jti": "<uuid-v4>", "sub": "<uuid-v5-of-clientId>", "azp": "order-service",
//   "iat": ..., "exp": iat + 30min, "typ": "Bearer", "scope": "roles", "client_id": "order-service",
//   "resource_access": {"order-service": {"roles": ["ROLE_INTERNAL"]}} }
```

## Notes

- **Single hard-coded client:** `generateAccessToken` always issues the token for the *configured* provider's `clientId` — the Basic Auth credentials are checked against it, and a matching (but different) client cannot obtain a token.
- The `resource_access` claim is omitted entirely when the `authorities` constructor argument is empty (though the constructor requires it non-empty, a runtime-empty set would still be handled).
- The `clientAddress` claim mentioned in logs is commented out in the source — it depends on `LogContext` populated elsewhere.
- Construction failures surface early: a malformed PEM or non-RSA key throws during bean creation (`SecurityException` if the `RSASSASigner` cannot be created).
- Note the deliberate asymmetry with `OAuth2Provider`: `jwksUrl` may stay `null` for the internal provider (its keys are published via `getJwks()`, not fetched).

## See Also

- [JwtGeneratorService](../service/JwtGeneratorService.md) — the interface contract
- [OAuth2Provider](../domain/OAuth2Provider.md) — provider descriptor (clientId/secret/tokenUrl)
- [CompositeJwtDecoder](../jwt/CompositeJwtDecoder.md) — the verification side of JWTs
- [Module README](../../../../../../README.md)
- Cucumber tests: [JwtGeneratorService.feature](../../../../../../src/test/resources/cucumber/JwtGeneratorService.feature)
