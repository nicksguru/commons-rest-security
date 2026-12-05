# JwtAuthPipelineConverter

`guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipelineConverter` — module `commons-rest-security`.

A Spring `Converter<Jwt, AbstractAuthenticationToken>` that runs a `JwtAuthPipeline` and wraps its output principal into `BearerTokenAuthentication`. Use it as the JWT authentication converter passed to `HttpSecurityConfigurer.withJwtAuthentication(...)`; it resembles Spring's native `JwtBearerTokenAuthenticationConverter` but lets you plug in your own principal class via the pipeline.

## Overview

- Constructor takes a `JwtAuthPipeline<? extends OAuth2AuthenticatedPrincipal>` (Lombok `@RequiredArgsConstructor`, argument must not be `null`).
- `convert(Jwt)` is called by `JwtAuthenticationProvider#authenticate(Authentication)` after the JWT signature/expiration check passed.
- Builds an `OAuth2AccessToken` of type `BEARER` from `jwt.getTokenValue()`, `jwt.getIssuedAt()`, `jwt.getExpiresAt()` and returns a `BearerTokenAuthentication(principal, accessToken, principal.getAuthorities())`.
- Throws `IllegalArgumentException` when the pipeline output is `null` (i.e. no step produced a principal).

## Quick Start

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipeline;
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipelineConverter;

JwtAuthPipeline<CommonsUserPrincipal<AppRole>> pipeline = /* see JwtAuthPipeline */;

JwtAuthPipelineConverter converter = new JwtAuthPipelineConverter(pipeline);
// then: new HttpSecurityConfigurer(httpSecurity, requireSsl, entryPoint)
//          .withJwtAuthentication(converter)
```

## Examples

### Wiring end-to-end

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipelineConverter;
import guru.nicks.commons.security.HttpSecurityConfigurer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        JwtAuthPipelineConverter converter = new JwtAuthPipelineConverter(jwtAuthPipeline());

        return new HttpSecurityConfigurer(http, true, authenticationEntryPoint())
                .withJwtAuthentication(converter)
                .protectEndpoints(List.of("/api/**"), "ROLE_USER")
                .defaultAccessDenied(true)
                .getHttpSecurity()
                .build();
    }
}
```

### Conversion result

```java
import guru.nicks.commons.auth.jwt.pipeline.JwtAuthPipelineConverter;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;

JwtAuthPipelineConverter converter = /* ... */;

Authentication auth = converter.convert(jwt);
// auth instanceof BearerTokenAuthentication
// auth.getPrincipal() -> whatever the pipeline produced (OAuth2AuthenticatedPrincipal)
// auth.getAuthorities() -> principal.getAuthorities()
```

## Notes

- **Attributes must not be `null`:** `OAuth2AuthenticatedPrincipal.getAttributes()` returning `null` crashes `BearerTokenAuthentication` (it builds a `LinkedHashMap` from them) — make sure the principal produced by your pipeline always returns a map (see `CommonsUserPrincipal`, which normalizes to an empty map).
- The access token embedded in the result carries the raw JWT string; its lifetime mirrors the JWT's `iat`/`exp` claims.
- The converter performs no validation itself — malformed/unsigned tokens are rejected earlier by the `JwtDecoder`; business-level rejection (audience, email, username, roles, blocklist) happens inside the pipeline.

## See Also

- [JwtAuthPipeline](JwtAuthPipeline.md) — the pipeline this converter delegates to
- [HttpSecurityConfigurer](../../../security/HttpSecurityConfigurer.md) — `withJwtAuthentication(Converter)` wiring
- [CommonsUserPrincipal](../../domain/CommonsUserPrincipal.md) — typical principal type produced by the pipeline
- [Module README](../../../../../../../README.md)
