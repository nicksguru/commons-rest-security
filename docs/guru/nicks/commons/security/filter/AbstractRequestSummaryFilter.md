# AbstractRequestSummaryFilter

`guru.nicks.commons.security.filter.AbstractRequestSummaryFilter` — module `commons-rest-security`.

Abstract servlet filter that measures request duration and reports it — exactly once per request — to a `RequestSummaryLogger`, wrapping the response so headers can still be written after controllers have rendered. Extend it and register the subclass as a bean to get "Request finished with status [...]" summaries for every request; it does **not** auto-instantiate itself.

## Overview

- Extends `OncePerRequestFilter`; Lombok `@RequiredArgsConstructor` generates the `AbstractRequestSummaryFilter(RequestSummaryLogger requestSummaryLogger)` constructor subclasses must call.
- `doFilterInternal`:
  - stores request parameters in MDC right away (`LogContextFilter.storeRequestParametersInMdc(request)`) — at this point the URL is known even for static resources that later yield `304 Not Modified`;
  - wraps the response in `LoggingResponseWrapper` and lets the rest of the chain process the wrapped response.
- The wrapper hooks `getOutputStream()`, `sendError(int, String)`, `sendRedirect(String)` and `setStatus(int)` — the first hook that fires triggers the summary (duration = time since filter entry), guarded by an `AtomicBoolean` so logging happens exactly once even if multiple hooks fire.
- Logging failures are caught (`Failed to log request summary: ...`) so a broken logger never breaks the response.
- Registering early in the chain ensures the whole response (including Spring Security outcomes) is covered by the wrapper.

## Quick Start

```java
import guru.nicks.commons.rest.RequestSummaryLogger;
import guru.nicks.commons.security.filter.AbstractRequestSummaryFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class RequestLoggingConfig {

    @Bean
    public AbstractRequestSummaryFilter requestSummaryFilter(RequestSummaryLogger summaryLogger) {
        return new RequestSummaryFilter(summaryLogger);
    }

    public static class RequestSummaryFilter extends AbstractRequestSummaryFilter {
        public RequestSummaryFilter(RequestSummaryLogger summaryLogger) {
            super(summaryLogger);
        }
    }
}
```

## Examples

### What gets logged

For each request, exactly one summary line is produced through `RequestSummaryLogger.accept(String, HttpServletResponse, Duration)`:

```java
// GET /api/orders/42, completed in 42ms with status 200:
//   log (info): "Request finished with status [200 OK], took 42ms (avg ..., called ... times)"
//   response headers: response elapsed ms (+ response trace id, when Micrometer provided one)
// Same URI taking 6s with a 5s slow threshold:
//   log (warn): "Request finished with status [200 OK], took 6000ms [SLOW] (...)"
```

### Hook timing

```java
// Endpoints rendering a body: getOutputStream() fires the hook first,
// so response rendering time is NOT added to the measured duration.
// Endpoints without a body (or error/redirect paths): setStatus(...) /
// sendError(...) / sendRedirect(...) fire it instead.
```

## Notes

- **Single-shot guarantee:** the wrapper uses `alreadyLogged.compareAndSet(false, true)` — late `setStatus` calls after the body started streaming do not double-log.
- The filter stores MDC data itself before delegating, mirroring what `LogContextFilter` does, so summary logs carry method/URI/IP even for requests rejected before that filter runs.
- Subclasses rarely need more than the constructor — all behavior is in the base class; add ordering annotations or extra conditions in your subclass.
- The duration excludes body rendering for body-rendering endpoints (hook fires when the stream is fetched, not when it is flushed).

## See Also

- [RequestSummaryLogger](../../rest/RequestSummaryLogger.md) — the consumer of duration + response data
- [LogContextFilter](LogContextFilter.md) — MDC data the filter re-stores
- [HttpSecurityConfigurer](../HttpSecurityConfigurer.md) — chain configuration context
- [Module README](../../../../../../README.md)
