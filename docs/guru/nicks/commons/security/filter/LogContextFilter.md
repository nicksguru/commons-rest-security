# LogContextFilter

`guru.nicks.commons.security.filter.LogContextFilter` — module `commons-rest-security`.

Servlet filter that stores per-request data (app name, request path/method, client IP behind proxy, username) into SLF4J's `MDC` so every log line of the request carries this context. Insert it into the security filter chain right before the `AuthorizationFilter`; it does **not** auto-instantiate itself.

## Overview

- Extends `OncePerRequestFilter`; `doFilterInternal` calls `storeRequestParametersInMdc(HttpServletRequest)` and continues the chain.
- `storeRequestParametersInMdc(...)` (also a public static method) puts into MDC (via `LogContext` keys):
  - `LogContext.APP_NAME` — from `spring.application.name` (resolved through `ApplicationContextHolder.findApplicationName()`, absent name → not set);
  - `LogContext.REQUEST_PATH` — `request.getRequestURI()`;
  - `LogContext.REQUEST_METHOD` — `request.getMethod()`;
  - `LogContext.REMOTE_IP` — via `HttpRequestUtils.getRemoteIpBehindProxy(request)` (proxy-header aware);
  - `LogContext.USERNAME` — from `request.getUserPrincipal().getName()`, or **cleared** when no user is authenticated.
- Best placement: right before `AuthorizationFilter` — filters after it are skipped for denied requests, so MDC data would be missing from the denial logs.
- The static method is reused by `ExceptionDtoCreator` and `AbstractRequestSummaryFilter` for entry points / wrappers that bypass the filter chain.

## Quick Start

```java
import guru.nicks.commons.security.HttpSecurityConfigurer;
import guru.nicks.commons.security.filter.LogContextFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;

@Configuration
public class SecurityConfig {

    @Bean
    public LogContextFilter logContextFilter() {
        return new LogContextFilter();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http, LogContextFilter logContextFilter)
            throws Exception {

        http.addFilterBefore(logContextFilter, AuthorizationFilter.class);

        return new HttpSecurityConfigurer(http, true, authenticationEntryPoint())
                .protectEndpoints(List.of("/api/**"), "ROLE_USER")
                .defaultAccessDenied(true)
                .getHttpSecurity()
                .build();
    }
}
```

## Examples

### MDC after the filter runs

```java
// request: POST /api/orders from 203.0.113.7 via proxy, user 'johndoe', app 'order-service'
// MDC now contains: appName=order-service, requestPath=/api/orders,
//                   requestMethod=POST, remoteIp=203.0.113.7, username=johndoe
// every log statement in controllers/services down the chain carries these fields
```

### Stale-context cleanup

```java
import guru.nicks.commons.security.filter.LogContextFilter;
import jakarta.servlet.http.HttpServletRequest;

// MDC is thread-local: without cleanup, data from a previous request on the same
// thread would leak into unrelated log lines. The filter wipes USERNAME explicitly
// and overwrites all other keys with the current request's values.
HttpServletRequest request = /* ... */;
LogContextFilter.storeRequestParametersInMdc(request);
// safe to call from AuthenticationEntryPoint implementations too - Spring Security
// may reject a request before any filter had a chance to run
```

## Notes

- **Username is always reset first:** `LogContext.USERNAME.clear()` runs before the principal lookup, so anonymous requests cannot inherit the previous request's username.
- Missing app name leaves `APP_NAME` untouched rather than setting an empty value; everything else is always overwritten per request.
- Placement matters both ways: too early and the username (set by later authentication filters) is not yet available in the principal; too late (after `AuthorizationFilter`) and denied requests produce log lines without request context.
- The filter performs no logging of its own — it only prepares the MDC for downstream log statements.

## See Also

- [AbstractRequestSummaryFilter](AbstractRequestSummaryFilter.md) — re-uses `storeRequestParametersInMdc`
- [CustomCorsFilter](CustomCorsFilter.md) — companion filter
- [HttpSecurityConfigurer](../HttpSecurityConfigurer.md) — chain configuration
- [ExceptionDtoCreator](../../rest/ExceptionDtoCreator.md) — calls the static method for auth errors
- [Module README](../../../../../../README.md)
- Cucumber tests: [LogContextFilter.feature](../../../../../../src/test/resources/cucumber/LogContextFilter.feature)
