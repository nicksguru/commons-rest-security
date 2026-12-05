# JwtGeneratorService

`guru.nicks.commons.auth.service.JwtGeneratorService` — module `commons-rest-security`.

Interface for generating JWTs used in internal service-to-service REST calls — the OAuth2 *Client Credentials* flow served by your application. Implement it (or use `JwtGeneratorServiceImpl`) when other services authenticate against your `/oauth2/token`-like endpoint with Basic Auth.

## Overview

- `getJwks()` — returns the `JWKSet` (public signing keys) this service uses to sign JWTs; expose it at a JWKS endpoint so other services can verify your tokens.
- `generateAccessToken(String basicAuthHeader, MultiValueMap<String, String> formData)` — validates client credentials and grant type, then returns an `OAuth2AccessToken`.
  - `basicAuthHeader`: `Authorization` header in the form `Basic Base64-encoded-clientId:clientSecret`, per the OAuth2 spec (RFC 6749, section 4.4).
  - `formData`: form data containing `grant_type=client_credentials` (the only supported grant type).
- Throws `UnauthorizedException` when the Basic Auth header is invalid (unparseable, wrong client ID/secret) or the grant type is not `client_credentials`.
- The reference implementation is `JwtGeneratorServiceImpl`.

## Quick Start

```java
import guru.nicks.commons.auth.service.JwtGeneratorService;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.util.MultiValueMap;

JwtGeneratorService service = /* injected bean */;

// credentials of a client known to the service (must match the configured OAuth2Provider)
String basicAuthHeader = "Basic b3JkZXItc2VydmljZTpzM2NyM3Q="; // "order-service:s3cr3t"

MultiValueMap<String, String> formData = new LinkedMultiValueMap<>();
formData.add("grant_type", "client_credentials");

OAuth2AccessToken token = service.generateAccessToken(basicAuthHeader, formData);
token.getTokenValue();  // signed JWT, ready for 'Authorization: Bearer ...'
```

## Examples

### Exposing JWKS for other services

```java
import guru.nicks.commons.auth.service.JwtGeneratorService;
import com.nimbusds.jose.jwk.JWKSet;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class JwksController {

    private final JwtGeneratorService jwtGeneratorService;

    public JwksController(JwtGeneratorService jwtGeneratorService) {
        this.jwtGeneratorService = jwtGeneratorService;
    }

    public JWKSet jwks() {
        return jwtGeneratorService.getJwks();
    }
}
```

### Failure cases

```java
import guru.nicks.commons.auth.service.JwtGeneratorService;
import guru.nicks.commons.exception.http.UnauthorizedException;
import org.springframework.util.MultiValueMap;

JwtGeneratorService service = /* ... */;

// wrong secret, wrong client ID, malformed header,
// or grant_type != 'client_credentials' -> UnauthorizedException
try {
    service.generateAccessToken("Basic d3Jvbmc6Y3JlZGVudGlhbHM=", formData);
} catch (UnauthorizedException e) {
    // renders as HTTP 401; no detail about *which* part failed
}
```

## Notes

- The contract does not expose per-request customization (scopes, audiences): the token content is fixed by the implementation's constructor parameters.
- Credential validation failures deliberately do not disclose whether the client ID, the secret, or both were wrong (see `JwtGeneratorServiceImpl`).

## See Also

- [JwtGeneratorServiceImpl](../impl/JwtGeneratorServiceImpl.md) — the out-of-the-box implementation
- [OAuth2Provider](../domain/OAuth2Provider.md) — provider descriptor consumed by the implementation
- [Module README](../../../../../../README.md)
- Cucumber tests: [JwtGeneratorService.feature](../../../../../../src/test/resources/cucumber/JwtGeneratorService.feature)
