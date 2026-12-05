# SecurityBreachBlockerControllerAdvice

`guru.nicks.commons.rest.SecurityBreachBlockerControllerAdvice` — module `commons-rest-security`.

A `@ControllerAdvice` that blocks the Spring4Shell attack vector (CVE-2022-22965) by forbidding data binding to `class`-related properties on every `@ModelAttribute`. Register it as a bean and it applies to all controllers without any further wiring.

## Overview

- Annotated `@ControllerAdvice` + `@Order(10000)` — runs late among advices, after business ones.
- `@InitBinder` method `setAllowedFields(WebDataBinder)` calls `dataBinder.setDisallowedFields(...)` with the deny-list `"class.", "Class.", ".class.", ".Class."`.
- This closes the class-loader property binding path exploited by CVE-2022-22965 (see the [Rapid7 write-up](https://www.rapid7.com/blog/post/2022/03/30/spring4shell-zero-day-vulnerability-in-spring-framework)).
- No other behavior — no error handling, no response body changes.

## Quick Start

```java
import guru.nicks.commons.rest.SecurityBreachBlockerControllerAdvice;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class SecurityConfig {

    @Bean
    public SecurityBreachBlockerControllerAdvice securityBreachBlockerControllerAdvice() {
        return new SecurityBreachBlockerControllerAdvice();
    }
}
```

## Examples

### Effect on request binding

Once registered, any attempt to bind the forbidden properties through query/form parameters is rejected by Spring's data binder for all controllers:

```java
// GET /some-endpoint?class.module.URLLoader.packages=...   -> 'class.module...' binding denied
// GET /some-endpoint?Class.class=...                       -> denied
// GET /some-endpoint?name=john&age=42                      -> binds normally
```

## Notes

- The deny-list covers prefixed forms (`class.`, `Class.`) and suffixed forms (`.class`, `.Class`) of the property name — this is exactly the list applied by the source.
- Keep the advice registered even on patched JDKs/Spring versions: it is a cheap, defense-in-depth measure.
- `@Order(10000)` means it intentionally does not interfere with earlier advices' `@InitBinder` customizations.

## See Also

- [HttpSecurityConfigurer](../security/HttpSecurityConfigurer.md) — filter-chain hardening (HTTPS, stateless sessions, CSRF off)
- [Module README](../../../../../README.md)
