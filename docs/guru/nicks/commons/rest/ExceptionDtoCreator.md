# ExceptionDtoCreator

`guru.nicks.commons.rest.ExceptionDtoCreator` — module `commons-rest-security`.

Static utility that renders a `BusinessExceptionDto` for a caught exception: sets the HTTP status, copies additional response headers from `BusinessException` (with response-splitting sanitization), and logs the failure at the right level. Use it from your `@ControllerAdvice` / `AuthenticationEntryPoint` implementations so every error response follows the same contract.

## Overview

- Single public method: `createExceptionDtoAndSetHttpStatus(Throwable cause, Class<E> errorCodeClass, Function<E, HttpStatus> httpStatusMapper, Consumer<String> errorMessageConsumer, Supplier<BusinessExceptionDto> dtoSupplier, HttpServletRequest request, HttpServletResponse response)` (static, class is a Lombok `@UtilityClass`).
- First stores request parameters in MDC via `LogContextFilter.storeRequestParametersInMdc(HttpServletRequest)` — Spring Security may step in before the filter chain runs, so auth errors still get request IP etc. logged.
- Unwraps `InvocationTargetException` via `ExceptionUtils.unwrapInvocationTargetException(...)`.
- If `cause` is a `BusinessException` with non-blank header names/values in `getAdditionalResponseHeaders()`, they are set on the response — CR/LF/NUL characters are stripped to prevent HTTP response splitting; blank results are skipped.
- Parses `BusinessExceptionDto#errorCode()` into the given enum (`Enum.valueOf`); unknown codes log an error and are ignored.
- Logging policy for `"Rendering <dto> because of <compact stack trace>"`:
  - HTTP 5xx → passed to `errorMessageConsumer` (typically `log.error(...)`),
  - HTTP 4xx → `log.warn(...)`,
  - otherwise → `log.info(...)`.
- Records the status into `LogContext.RESPONSE_HTTP_STATUS`.

## Quick Start

```java
import guru.nicks.commons.rest.ExceptionDtoCreator;
import guru.nicks.commons.rest.dto.BusinessExceptionDto;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

BusinessExceptionDto dto = ExceptionDtoCreator.createExceptionDtoAndSetHttpStatus(
        ex,                           // caught exception
        AppErrorCode.class,           // enum to parse errorCode() into
        AppErrorCode::toHttpStatus,   // enum constant -> HttpStatus
        message -> log.error(message),
        () -> buildErrorDto(ex),      // application-specific DTO supplier
        request, response);
// response status + additional headers already set; 'dto' ready for the response body
```

## Examples

### Inside a @ControllerAdvice

Typical usage mirrors what an `@ExceptionHandler` method needs — the method returns the DTO, the response carries status and headers:

```java
import guru.nicks.commons.rest.ExceptionDtoCreator;
import guru.nicks.commons.rest.dto.BusinessExceptionDto;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;

@ControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(Exception.class)
    public BusinessExceptionDto handle(Exception ex, HttpServletRequest request,
            HttpServletResponse response) {

        return ExceptionDtoCreator.createExceptionDtoAndSetHttpStatus(
                ex,
                AppErrorCode.class,
                AppErrorCode::toHttpStatus,
                message -> log.error(message),
                () -> buildErrorDto(ex),
                request, response);
    }
}
```

### Error-code parsing behavior

```java
import guru.nicks.commons.rest.ExceptionDtoCreator;
import guru.nicks.commons.rest.dto.BusinessExceptionDto;

// dto.errorCode() == "NOT_FOUND" and AppErrorCode.NOT_FOUND exists
//   -> httpStatusMapper.apply(AppErrorCode.NOT_FOUND) sets the status
// dto.errorCode() == "TYPO" (no such constant)
//   -> Enum.valueOf throws IllegalArgumentException, which is caught and logged,
//      errorCode becomes null, and the mapper is called with null
// dto or dto.errorCode() == null -> errorCode null, mapper called with null
```

## Notes

- **Level discipline:** the full message (with compact stack trace) is *always* logged somewhere — passing 5xx messages to a consumer lets you route them to the error log; 4xx are warnings, everything else info. Log monitors should therefore never miss a stack trace, while client errors don't pollute error dashboards.
- Additional headers are set even when the response already committed headers elsewhere — but any `HttpServletResponse.setHeader` failure is swallowed so the response is sent regardless.
- The `dtoSupplier` decides the DTO content; this class only reads its `errorCode()` and renders a log message around it.
- `HttpStatus.resolve(int)` is used to classify the final status; statuses unknown to Spring (some cloud providers have custom codes) fall into the `info` branch.

## See Also

- [RequestSummaryLogger](RequestSummaryLogger.md) — post-request summary logging
- [BusinessExceptionAuthenticationEntryPoint](../security/BusinessExceptionAuthenticationEntryPoint.md) — entry point rendering similar JSON DTOs
- [LogContextFilter](../security/filter/LogContextFilter.md) — the MDC data this class re-stores
- [Module README](../../../../../README.md)
- Cucumber tests: [ExceptionDtoCreator.feature](../../../../../src/test/resources/cucumber/ExceptionDtoCreator.feature)
