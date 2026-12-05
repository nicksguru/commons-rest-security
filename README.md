# [Nicks.Guru](https://nicks.guru) REST Security

![Latest version](https://img.shields.io/maven-central/v/guru.nicks.commons/rest-security?filter=!25.*&label=Latest%20version:&cacheSeconds=10800)
:rocket:
![Release date](https://img.shields.io/maven-central/last-update/guru.nicks.commons/rest-security?label=&color=orange&cacheSeconds=10800)

REST security helpers.

## Versioning

The version format is inspired by [Scalver](https://scalver.org) and looks like `M.yymmdd.N` (in UTC timezone), where:

* `M`  - major version, same as in [SemVer](https://semver.org): starts from 0, increments in case of backwards
  incompatibility
* `yy` - year minus 2000: 25 for 2025, 100 for 2100
* `mm` - month (zero-padded): 01 = Jan, 02 = Feb, 12 = Dec
* `dd` - day of month (zero-padded): 01 to 31
* `N`  - incremental build number, starts from 0 every day

## Usage

See full version history on
[Maven Central](https://central.sonatype.com/namespace/guru.nicks.commons), use as follows:

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>guru.nicks.commons</groupId>
            <artifactId>bom</artifactId>
            <!-- 400.* for Sprint Boot 4; 300.* for Spring Boot 3 -->
            <version>400.261119.0</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>

<dependencies>
    <dependency>
        <groupId>guru.nicks.commons</groupId>
        <artifactId>rest-security</artifactId>
    </dependency>
</dependencies>
```

## Documentation

To browse the API documentation, click [here](https://nicks.guru/commons/commons-rest-security/apidocs).

This software adheres to the BDD (Behavior-Driven Development) approach. See module usage examples in Cucumber
test [scenarios](src/test/resources/cucumber/) and [steps](src/test/java/guru/nicks/cucumber/).

### Usage Examples

Copy-paste-ready boilerplate for the classes of this module, one page per class (docs mirror the package structure).

#### `guru.nicks.commons.auth.domain` — auth domain models

| Class                                                                               | Purpose                                                                                                                                             |
|-------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------|
| [CommonsUserPrincipal](docs/guru/nicks/commons/auth/domain/CommonsUserPrincipal.md) | Immutable authenticated-user principal merging `UserDetails` + `OAuth2AuthenticatedPrincipal` + OpenID profile, roles auto-converted to authorities |
| [OAuth2Provider](docs/guru/nicks/commons/auth/domain/OAuth2Provider.md)             | Immutable auth-provider descriptor: id, JWKS/token URLs, client credentials (`internal` = the service-to-service issuer)                            |
| [OpenIdUserProfile](docs/guru/nicks/commons/auth/domain/OpenIdUserProfile.md)       | OpenID standard-claims subset of a user profile, with sorted roles and bare-profile checksum support                                                |

#### `guru.nicks.commons.auth.impl` — JWT generation

| Class                                                                                   | Purpose                                                                                                                       |
|-----------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------|
| [JwtGeneratorServiceImpl](docs/guru/nicks/commons/auth/impl/JwtGeneratorServiceImpl.md) | Signs internal service-to-service JWTs: Client Credentials grant over Basic Auth, RS256 from a PEM key, Keycloak-style claims |

#### `guru.nicks.commons.auth.jwt` — JWT decoding

| Class                                                                                                      | Purpose                                                                                                                 |
|------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------|
| [CompositeJwtDecoder](docs/guru/nicks/commons/auth/jwt/CompositeJwtDecoder.md)                             | Tries several `JwtDecoder`s in chain order (the winner is tried first), rejects blank tokens and expired key chains     |
| [SelfRefreshingCompositeJwtDecoder](docs/guru/nicks/commons/auth/jwt/SelfRefreshingCompositeJwtDecoder.md) | `CompositeJwtDecoder` that re-downloads JWKS/PEM keys preemptively and asynchronously, with retries, before they expire |

#### `guru.nicks.commons.auth.jwt.pipeline` — JWT authentication pipeline

| Class                                                                                             | Purpose                                                                                                                    |
|---------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------|
| [JwtAuthPipeline](docs/guru/nicks/commons/auth/jwt/pipeline/JwtAuthPipeline.md)                   | Runs `Jwt` → principal steps; wraps every failure into `InsufficientAuthenticationException` so the entry point renders it |
| [JwtAuthPipelineConverter](docs/guru/nicks/commons/auth/jwt/pipeline/JwtAuthPipelineConverter.md) | Spring `Converter<Jwt, AbstractAuthenticationToken>` wrapping pipeline output into `BearerTokenAuthentication`             |
| [RejectBlockedJwtStep](docs/guru/nicks/commons/auth/jwt/pipeline/RejectBlockedJwtStep.md)         | Rejects block-listed (revoked) JWTs with `AuthTokenBlockedException`                                                       |
| [RejectUnsignedJwtStep](docs/guru/nicks/commons/auth/jwt/pipeline/RejectUnsignedJwtStep.md)       | Rejects `alg=none`/missing-signature JWTs (`BadJwtException`) — must be the first pipeline step                            |
| [RestrictJwtAudienceStep](docs/guru/nicks/commons/auth/jwt/pipeline/RestrictJwtAudienceStep.md)   | Restricts JWT AZP/AUD claims to an allow-list of client IDs (`BadJwtException` otherwise)                                  |
| [RestrictUserEmailStep](docs/guru/nicks/commons/auth/jwt/pipeline/RestrictUserEmailStep.md)       | Allow-lists the user email by OR-combined regex patterns (`EmailNotAllowedException`)                                      |
| [RestrictUserRolesStep](docs/guru/nicks/commons/auth/jwt/pipeline/RestrictUserRolesStep.md)       | Deny-lists user roles (`UserAccountDisabledException`)                                                                     |
| [RestrictUsernameStep](docs/guru/nicks/commons/auth/jwt/pipeline/RestrictUsernameStep.md)         | Deny-lists usernames, case-insensitively (`UserAccountDisabledException`)                                                  |

#### `guru.nicks.commons.auth.service` — JWT generation service

| Class                                                                              | Purpose                                                                                                            |
|------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------|
| [JwtGeneratorService](docs/guru/nicks/commons/auth/service/JwtGeneratorService.md) | Interface for issuing internal service-to-service JWTs (Client Credentials grant) and exposing the public `JWKSet` |

#### `guru.nicks.commons.rest` — REST helpers

| Class                                                                                                          | Purpose                                                                                                                 |
|----------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------|
| [ExceptionDtoCreator](docs/guru/nicks/commons/rest/ExceptionDtoCreator.md)                                     | Renders `BusinessExceptionDto` + HTTP status + sanitized extra headers, with level-aware error logging                  |
| [RequestSummaryLogger](docs/guru/nicks/commons/rest/RequestSummaryLogger.md)                                   | One summary log line + response headers + MDC per request; log level chosen by HTTP status and a slow-request threshold |
| [SecurityBreachBlockerControllerAdvice](docs/guru/nicks/commons/rest/SecurityBreachBlockerControllerAdvice.md) | `@ControllerAdvice` blocking the Spring4Shell (CVE-2022-22965) `class.*` data-binding vector                            |

#### `guru.nicks.commons.security` — security chain

| Class                                                                                                                      | Purpose                                                                                                                    |
|----------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------|
| [BusinessExceptionAuthenticationEntryPoint](docs/guru/nicks/commons/security/BusinessExceptionAuthenticationEntryPoint.md) | Renders authentication failures as JSON DTO; `WWW-Authenticate` Basic/Bearer chosen by config and Actuator paths           |
| [HttpSecurityConfigurer](docs/guru/nicks/commons/security/HttpSecurityConfigurer.md)                                       | Fluent `HttpSecurity` setup: stateless defaults, HTTPS redirect, Basic/JWT auth, prioritized URL protection, deny-all last |

#### `guru.nicks.commons.security.filter` — servlet filters

| Class                                                                                                   | Purpose                                                                                                               |
|---------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------|
| [AbstractRequestSummaryFilter](docs/guru/nicks/commons/security/filter/AbstractRequestSummaryFilter.md) | Base filter measuring request duration and reporting it exactly once via `RequestSummaryLogger`                       |
| [CustomCorsFilter](docs/guru/nicks/commons/security/filter/CustomCorsFilter.md)                         | Echoes `Origin` into `Access-Control-Allow-Origin` and answers `OPTIONS` pre-flights; must run before Spring Security |
| [LogContextFilter](docs/guru/nicks/commons/security/filter/LogContextFilter.md)                         | Puts app name, request path/method, client IP behind proxy and username into MDC for every log line of the request    |

## AI Tip

Grab a 10% discount on **GLM Coding Plan**.

🚀 Full support for 10+ top coding tools such as Claude Code, Cursor, Cline, Kilo Code, Roo Code.
**[Subscribe now](https://z.ai/subscribe?ic=FQFBJRY7RM)** and take advantage of the limited-time offer.

![score](assets/glm47-score.png)

## Disclaimer

THIS CODE IS PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE. USE AT YOUR OWN RISK.

Copyright © 2025-2026 [nicks.guru](https://nicks.guru). All rights reserved.
