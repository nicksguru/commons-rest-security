# CustomCorsFilter

`guru.nicks.commons.security.filter.CustomCorsFilter` — module `commons-rest-security`.

A `CorsFilter` that echoes the request's `Origin` header back in `Access-Control-Allow-Origin` (instead of Spring's "* or exactly one domain" limitation) and terminates `OPTIONS` pre-flight requests itself. Register it as low as possible in the filter order — before Spring Security — so even 401 responses carry CORS headers browsers can read.

## Overview

- Constructor: `CustomCorsFilter(CorsConfigurationSource configSource)` (must not be `null`; passed to the parent `CorsFilter`); does **not** auto-instantiate itself.
- `doFilterInternal`:
  - fetches the per-request `CorsConfiguration`; `null` config or blank `Origin` header → plain chain continuation (same-origin request, nothing to do);
  - when the origin is accepted (`CorsConfiguration.checkOrigin(...)` non-`null` — matches either an allow-list entry or the "all origins" configuration), sets `Access-Control-Allow-Origin: <origin>` and `Vary: Origin`; otherwise logs `Origin '<origin>' rejected` (warn);
  - for `OPTIONS` requests, renders the pre-flight response immediately and stops the chain: `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers` (non-blank values only), `Access-Control-Allow-Credentials` (`true`/`false`), `Access-Control-Max-Age` (or `0`), `Content-Length: 0`, `Content-Type: text/plain; charset=UTF-8`, status **200 OK**;
  - non-OPTIONS requests continue down the chain with the CORS headers already set.

## Quick Start

```java
import guru.nicks.commons.security.filter.CustomCorsFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

@Configuration
public class CorsConfig {

    @Bean
    public CustomCorsFilter customCorsFilter() {
        var config = new CorsConfiguration();
        config.setAllowedOrigins(List.of("https://app.example.com"));  // or List.of("*")
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        config.setAllowCredentials(true);
        config.setMaxAge(3600L);

        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);

        return new CustomCorsFilter(source);
    }
}
```

## Examples

### Origin mirroring

```java
// Request:  Origin: https://app.example.com  (listed in config)
// Response: Access-Control-Allow-Origin: https://app.example.com
//           Vary: Origin
// (the concrete origin is echoed; '*' is never sent, which browsers require
//  whenever credentials are involved)

// Request:  Origin: https://evil.example.net  (not listed)
// Response: no Access-Control-Allow-Origin header; log: Origin '...' rejected

// Request:  no Origin header (same-domain call)
// Response: filter is a no-op, chain continues untouched
```

### Pre-flight (OPTIONS) handling

```java
// OPTIONS /api/orders with Origin: https://app.example.com
// -> response assembled by the filter itself (controller never invoked):
//    Access-Control-Allow-Origin: https://app.example.com
//    Access-Control-Allow-Methods: GET, POST, PUT, DELETE
//    Access-Control-Allow-Headers: Authorization, Content-Type
//    Access-Control-Allow-Credentials: true
//    Access-Control-Max-Age: 3600
//    Content-Length: 0, status 200
```

## Notes

- **Filter order matters:** it must step in *before* Spring Security. Otherwise 401 responses have no `Access-Control-Allow-Origin`, browsers reject them on CORS grounds, and web apps never see the authentication failure payload.
- Offloading `OPTIONS` to a proxy (CDN/gateway) is still recommended for latency, but this filter remains necessary for payload-carrying requests: their responses need `Access-Control-Allow-Origin` too.
- The decision reuses `CorsConfiguration.checkOrigin(...)`, so wildcard subdomain patterns configured in Spring's `CorsConfiguration` keep working.
- `Access-Control-Allow-Methods` / `Access-Control-Allow-Headers` are written only when the configuration values are non-blank (`HttpRequestUtils.setNonBlankHeader(...)`).

## See Also

- [HttpSecurityConfigurer](../HttpSecurityConfigurer.md) — security chain configuration
- [LogContextFilter](LogContextFilter.md) — companion request-scoped filter
- [Module README](../../../../../../README.md)
- Cucumber tests: [CustomCorsFilter.feature](../../../../../../src/test/resources/cucumber/CustomCorsFilter.feature)
