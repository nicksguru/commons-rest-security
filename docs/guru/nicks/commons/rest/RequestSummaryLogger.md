# RequestSummaryLogger

`guru.nicks.commons.rest.RequestSummaryLogger` — module `commons-rest-security`.

Request-completion recorder that writes response headers, populates MDC logging context and emits one summary log line (`Request finished with status [200 OK], took 42ms ...`) — with log level chosen automatically from the HTTP status and a configurable "slow request" flag. Use it from `AbstractRequestSummaryFilter`, or directly wherever a request duration is known.

## Overview

- Implements `TriConsumer<String, HttpServletResponse, Duration>`: `accept(String requestUri, HttpServletResponse response, Duration requestDuration)`.
- Constructor: `RequestSummaryLogger(DurationStatistics durationStatistics, @Nullable Duration slowThreshold)` — a `null`/non-positive threshold disables slow-request marking.
- On `accept`, it:
  - sets response headers: `LogContext.RESPONSE_MS_ELAPSED_HEADER` (always) and `LogContext.RESPONSE_TRACE_ID_HEADER` (when Micrometer stored `LogContext.TRACE_ID` in MDC);
  - puts into MDC: `LogContext.RAM_MAX_MB` / `LogContext.RAM_FREE_MB` (via `JvmUtils`), `LogContext.RESPONSE_MS_ELAPSED`, `LogContext.RESPONSE_HTTP_STATUS`;
  - accumulates per-URI statistics via `DurationStatistics.accumulateMillis(...)` (average duration and call-count magnitude, appended to the log line);
  - appends ` [SLOW]` when the duration exceeds the threshold.
- Nested `LoggerDetector` utility picks the log `Consumer<String>`: `<=399` → info (warn if slow), `400–499` → warn, `500–599` → error, `>=600` → info (warn if slow); results are cached in a small Caffeine cache (`detect(int httpStatusCode, boolean requestIsSlow)`).
- HTTP statuses unknown to Spring are logged as bare numeric codes (`HttpRequestUtils.resolveHttpStatus(int)`).

## Quick Start

```java
import guru.nicks.commons.rest.RequestSummaryLogger;
import guru.nicks.commons.utils.DurationStatistics;

import java.time.Duration;

// warn on requests slower than 5 seconds
RequestSummaryLogger summaryLogger = new RequestSummaryLogger(
        new DurationStatistics(), Duration.ofSeconds(5));

summaryLogger.accept("/api/orders", httpResponse, Duration.ofMillis(42));
// log (info): "Request finished with status [200 OK], took 42ms"
// response headers: response-trace-id (if present), response elapsed ms
```

## Examples

### Wired through AbstractRequestSummaryFilter

The filter measures the duration and calls `accept` exactly once per request:

```java
import guru.nicks.commons.rest.RequestSummaryLogger;
import guru.nicks.commons.security.filter.AbstractRequestSummaryFilter;
import guru.nicks.commons.utils.DurationStatistics;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;

@Configuration
public class RequestLoggingConfig {

    @Bean
    public RequestSummaryLogger requestSummaryLogger() {
        return new RequestSummaryLogger(new DurationStatistics(), Duration.ofSeconds(5));
    }

    @Bean
    public AbstractRequestSummaryFilter requestSummaryFilter(RequestSummaryLogger logger) {
        return new MyRequestSummaryFilter(logger);   // your subclass, see AbstractRequestSummaryFilter
    }
}
```

### LoggerDetector levels

```java
import guru.nicks.commons.rest.RequestSummaryLogger;

import java.util.function.Consumer;

Consumer<String> logger;

logger = RequestSummaryLogger.LoggerDetector.detect(200, false);
logger.accept("...");  // info  (RequestSummaryLogger.DEFAULT_LOGGER)

logger = RequestSummaryLogger.LoggerDetector.detect(200, true);
logger.accept("...");  // warn  (slow success)

logger = RequestSummaryLogger.LoggerDetector.detect(404, false);
logger.accept("...");  // warn  (client errors - slow or not)

logger = RequestSummaryLogger.LoggerDetector.detect(500, false);
logger.accept("...");  // error (server errors - slow or not)

logger = RequestSummaryLogger.LoggerDetector.detect(599, true);
logger.accept("...");  // error
```

## Notes

- **Slow successes are warnings:** a 200 response that took too long is logged as warn, while client (4xx) and server (5xx) errors are warn/error regardless of duration.
- `DEFAULT_LOGGER` (`RequestSummaryLogger.LoggerDetector.DEFAULT_LOGGER`) is `log::info` and the fallback for statuses outside the defined ranges.
- The `LoggerDetector` result is cached (Caffeine, max 100 entries, key = `httpStatusCode * 10 + (slow ? 1 : 0)`) because status 200 dominates real traffic.
- The per-URI average/count figures come from `DurationStatistics` and are magnitudes ("hundreds of ms") — treat them as indicative, not exact.
- RAM figures are cached by `JvmUtils` (about 2 minutes TTL) and may change at any moment, including the max limit.

## See Also

- [AbstractRequestSummaryFilter](../security/filter/AbstractRequestSummaryFilter.md) — the filter that feeds this logger
- [LoggerDetector feature](../../../../../src/test/resources/cucumber/LoggerDetector.feature) — BDD scenarios for the level mapping
- [ExceptionDtoCreator](ExceptionDtoCreator.md) — error-response rendering
- [Module README](../../../../../README.md)
- Cucumber tests: [RequestSummaryLogger.feature](../../../../../src/test/resources/cucumber/RequestSummaryLogger.feature)
