# BusinessExceptionAuthenticationEntryPoint

`guru.nicks.commons.security.BusinessExceptionAuthenticationEntryPoint` — module `commons-rest-security`.

An `AuthenticationEntryPoint` that renders authentication failures as a JSON exception DTO instead of Spring's default HTML/plain output. Use it as the entry point for `HttpSecurityConfigurer` so 401 responses carry a structured body, choosing the `WWW-Authenticate` scheme (Basic or Bearer) based on global Basic Auth and Actuator paths.

## Overview

- Constructor: `BusinessExceptionAuthenticationEntryPoint(BiFunction<? super Throwable, String, BusinessExceptionDto> exceptionDtoCreator, Function<BusinessException, HttpStatus> httpStatusCreator, ObjectMapper objectMapper, String basicAuthRealm, boolean hasGlobalBasicAuth)` — all validated (`null`/blank rejected).
- `commence(HttpServletRequest, HttpServletResponse, AuthenticationException)`:
  - picks the delegate: Basic when `hasGlobalBasicAuth` is `true` or the request URI is `/actuator` or starts with `/actuator/`; Bearer otherwise;
  - the Basic delegate (`CustomBasicAuthenticationEntryPoint`) adds only the `WWW-Authenticate: Basic realm="<realm>"` header — no HTML body, the same JSON is printed for both schemes;
  - finds the first `BusinessException` in the exception chain (via `ExceptionUtils.getThrowableList(...)`); when none is found, wraps the original in `UnauthorizedException` — cause messages (e.g. `Token expired`) are hidden to avoid leaking anything sensitive;
  - sets the HTTP status via `httpStatusCreator`, `Content-Type: application/json`, and writes `exceptionDtoCreator.apply(e, request.getRequestURI())` as JSON with the injected Jackson `ObjectMapper`.
- IO failures while calling the delegate are rethrown as `SecurityException`.

## Quick Start

```java
import guru.nicks.commons.security.BusinessExceptionAuthenticationEntryPoint;
import guru.nicks.commons.rest.dto.BusinessExceptionDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;

import java.util.function.BiFunction;
import java.util.function.Function;

@Configuration
public class EntryPointConfig {

    @Bean
    public BusinessExceptionAuthenticationEntryPoint authenticationEntryPoint(
            ObjectMapper objectMapper) {

        BiFunction<? super Throwable, String, BusinessExceptionDto> dtoCreator =
                (throwable, requestUri) -> buildErrorDto(throwable, requestUri);

        Function<BusinessException, HttpStatus> statusCreator =
                businessException -> HttpStatus.UNAUTHORIZED;

        return new BusinessExceptionAuthenticationEntryPoint(
                dtoCreator, statusCreator, objectMapper,
                "My Realm",           // Basic Auth realm name
                false);               // no global Basic Auth -> Bearer by default
    }
}
```

## Examples

### Scheme selection

```java
import guru.nicks.commons.security.BusinessExceptionAuthenticationEntryPoint;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;

BusinessExceptionAuthenticationEntryPoint entryPoint = /* ... */;

// URI '/actuator/health' -> WWW-Authenticate: Basic realm="My Realm"
// URI '/api/orders'      -> Bearer scheme (Spring's BearerTokenAuthenticationEntryPoint delegate)
// hasGlobalBasicAuth=true -> Basic scheme for ALL URIs
entryPoint.commence(request, response, authenticationException);
// ...followed by JSON body: response status + Content-Type + DTO
```

### DTO and status extraction

```java
import guru.nicks.commons.exception.BusinessException;
import guru.nicks.commons.exception.http.UnauthorizedException;
import guru.nicks.commons.rest.dto.BusinessExceptionDto;
import org.springframework.http.HttpStatus;

import java.util.function.BiFunction;
import java.util.function.Function;

// exception chain is searched for the first BusinessException;
// AuthTokenBlockedException / EmailNotAllowedException / UserAccountDisabledException
// (thrown by JWT pipeline steps) all extend it, so their codes can reach the client
BiFunction<? super Throwable, String, BusinessExceptionDto> dtoCreator =
        (throwable, requestUri) -> toDto(throwable);

Function<BusinessException, HttpStatus> statusCreator =
        businessException -> HttpStatus.UNAUTHORIZED;
```

## Notes

- **Response body is always JSON** — even for the Basic scheme, unlike Spring's `BasicAuthenticationEntryPoint` which renders HTML by default.
- The delegate's headers are set first, then the JSON is appended to the same response — the status set by the delegate is overridden by `httpStatusCreator`.
- Raw cause messages are intentionally not forwarded: the `UnauthorizedException` fallback masks potentially sensitive details of the underlying `AuthenticationException`.
- Delegate lookup is path-based: only the exact URI `/actuator` and the `/actuator/` prefix are treated as Actuator endpoints.

## See Also

- [HttpSecurityConfigurer](HttpSecurityConfigurer.md) — passes this entry point to Basic/JWT configuration
- [ExceptionDtoCreator](../rest/ExceptionDtoCreator.md) — DTO rendering for regular controller errors
- [JwtAuthPipelineConverter](../auth/jwt/pipeline/JwtAuthPipelineConverter.md) — pipeline exceptions arriving here are wrapped in `InsufficientAuthenticationException`
- [Module README](../../../../../README.md)
