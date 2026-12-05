# HttpSecurityConfigurer

`guru.nicks.commons.security.HttpSecurityConfigurer` — module `commons-rest-security`.

Fluent builder that applies the module's opinionated settings to Spring's `HttpSecurity` (stateless sessions, CSRF/formLogin off, optional HTTPS redirect) and declares URL-based authorization rules. In each application, create a `SecurityFilterChain` bean by calling `getHttpSecurity().build()` on a fully configured instance.

## Overview

- Constructor: `HttpSecurityConfigurer(HttpSecurity httpSecurity, boolean requireSsl, AuthenticationEntryPoint authenticationEntryPoint)`; immediately applies defaults:
  - CSRF and form login disabled (Basic auth needs no CSRF),
  - `SessionCreationPolicy.STATELESS` (JWT tokens carry the state),
  - `redirectToHttps(withDefaults())` when `requireSsl` is `true` (explicit, because the old `security.requireSsl` property only enforced HTTPS with Basic Auth).
- `withBasicAuthentication(String realmName)` — registers HTTP Basic with the configured entry point.
- `withJwtAuthentication(Converter<Jwt, AbstractAuthenticationToken> jwtConverter)` — registers the OAuth2 resource server (JWT) with the configured entry point.
- `protectEndpoints(Collection<String> mvcMatchers, String... hasAnyAuthority)` — pattern list guarded by ANY of the authorities; empty varargs = any authenticated user. Patterns are `URL` or `HttpMethod URL` (e.g. `POST /api/orders/**`), PathPattern (MVC) style — regex chars `[ ] { } + ?`, `..`, `//` and `\` are rejected to avoid path-traversal/Ant-pattern confusion.
- `protectEndpoints(Map<String, List<String>> authorityToMvcPatterns, ToIntFunction<String> authorityPriority)` — multiple authorities at once, processed in priority order (equal priorities throw `IllegalArgumentException`); overlapping URLs make order matter.
- `protectWithAnyAuth(Collection<String> mvcMatchers)` — shortcut for "authenticated" rules.
- `defaultAccessDenied(boolean)` — applies `denyAll()` to everything else; must be called **last** (allow rules after it throw `IllegalStateException`, and it cannot be undone).
- `withCustomizers(Consumer<? super HttpSecurityConfigurer>...)` — applies lambdas for extra tweaks.
- `createRawPathMatcher(String mvcPattern)` — `RequestMatcher` for raw (non-MVC) paths, e.g. 3rd-party servlets.
- Constant `EVERYTHING_MVC_PATTERN` = `"/**"`.

## Quick Start

```java
import guru.nicks.commons.security.HttpSecurityConfigurer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.SecurityFilterChain;

import java.util.List;

@Configuration
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return new HttpSecurityConfigurer(http, true, authenticationEntryPoint())  // HTTPS-only
                .withBasicAuthentication("My Realm")
                .withJwtAuthentication(jwtAuthPipelineConverter())
                .protectEndpoints(List.of("/actuator/**"), "ROLE_MONITORING")
                .protectEndpoints(List.of("POST /api/orders/**", "/api/orders/**"), "ROLE_USER")
                .protectWithAnyAuth(List.of("/api/profile"))
                .defaultAccessDenied(true)   // always last!
                .getHttpSecurity()
                .build();
    }
}
```

## Examples

### Authority-ordered protection

```java
import guru.nicks.commons.security.HttpSecurityConfigurer;
import org.springframework.security.web.SecurityFilterChain;

import java.util.List;
import java.util.Map;

HttpSecurityConfigurer configurer = new HttpSecurityConfigurer(http, true, entryPoint);

configurer.protectEndpoints(
        Map.of(
                "ROLE_ADMIN", List.of("/api/admin/**"),
                "ROLE_USER", List.of("/api/**")),
        authority -> switch (authority) {
            case "ROLE_ADMIN" -> 1;   // more specific rule first
            default -> 2;
        });
// rules are applied in priority order; overlapping URLs resolve towards the earlier authority
```

### Pattern syntax and method-specific rules

```java
import guru.nicks.commons.security.HttpSecurityConfigurer;

import java.util.List;

HttpSecurityConfigurer configurer = /* ... */;

// "URL" -> all HTTP methods for the pattern
configurer.protectEndpoints(List.of("/api/orders/**"), "ROLE_USER");

// "METHOD URL" -> one HTTP method only
configurer.protectEndpoints(List.of("POST /api/orders"), "ROLE_USER");
configurer.protectEndpoints(List.of("GET /api/orders/*"), "ROLE_USER");

// authenticated users of any authority
configurer.protectWithAnyAuth(List.of("/api/profile/**"));
```

### Filter registration for custom servlet filters

```java
import guru.nicks.commons.security.HttpSecurityConfigurer;
import guru.nicks.commons.security.filter.LogContextFilter;
import guru.nicks.commons.security.filter.CustomCorsFilter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.SecurityFilterChain;

HttpSecurityConfigurer configurer = new HttpSecurityConfigurer(http, true, entryPoint);
LogContextFilter logContextFilter = /* ... */;

// LogContextFilter: best right before the authorization filter,
// so MDC data is present when access is granted or denied
http.addFilterBefore(logContextFilter, AuthorizationFilter.class);

SecurityFilterChain filterChain = configurer
        .protectEndpoints(List.of("/api/**"), "ROLE_USER")
        .defaultAccessDenied(true)
        .getHttpSecurity()
        .build();

// CustomCorsFilter: order must be as low as possible (before Spring Security),
// otherwise 401 responses lack CORS headers
CustomCorsFilter customCorsFilter = /* ... */;
```

## Notes

- **Rule order is everything:** `defaultAccessDenied(true)` flips an internal flag; any `protectEndpoints(...)` call afterwards throws `IllegalStateException("Deny-all rule already present. Put all Allow rules above it.")`, and calling `defaultAccessDenied(false)` after denying throws too.
- **Patterns are PathPattern, not Ant:** only `*`, `**` and `{placeholder}`-free paths are allowed; `[`, `]`, `{`, `}`, `+`, `?` are rejected (`MVC patterns are not Ant patterns`), as are `..`, `//` and `\` (path traversal).
- Empty matcher collections log a warning (`No endpoints to protect with ...`) and are skipped silently.
- `createRawPathMatcher` parses the pattern per request (`ServletRequestPathUtils.parseAndCache`), enabling protection of paths handled outside MVC.
- The entry point passed to the constructor is reused by both `withBasicAuthentication` and `withJwtAuthentication` — see `BusinessExceptionAuthenticationEntryPoint` for the JSON-rendering implementation.

## See Also

- [BusinessExceptionAuthenticationEntryPoint](BusinessExceptionAuthenticationEntryPoint.md) — entry point implementation
- [JwtAuthPipelineConverter](../auth/jwt/pipeline/JwtAuthPipelineConverter.md) — converter for `withJwtAuthentication`
- [LogContextFilter](filter/LogContextFilter.md), [CustomCorsFilter](filter/CustomCorsFilter.md), [AbstractRequestSummaryFilter](filter/AbstractRequestSummaryFilter.md) — filters to register alongside
- [Module README](../../../../../README.md)
- Cucumber tests: [HttpSecuriryConfigurer.feature](../../../../../src/test/resources/cucumber/HttpSecuriryConfigurer.feature)
