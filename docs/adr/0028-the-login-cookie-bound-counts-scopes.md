# The login-cookie size bound counts the scopes

<a id="adr-0028"></a>

- **Decision:** the sealed login cookie also holds the requested scopes. Configuration validation counts the configured scopes with the issuer, client id and longest redirect URI in its configuration budget. `begin_login` measures the sealed cookie, per-login scopes included, and refuses one larger than a browser keeps before it returns a redirect. The design's limit table owns both limits.
- **Need:** the cookie-size clause of [ADR 0026](0026-pending-logins-live-in-sealed-browser-cookies.md) bounded the issuer, client id and redirect URI only. A long scope list sealed a cookie over the 4 KiB a browser keeps, so `begin_login` returned a redirect and the callback could only fail as `LoginCookieMissing`. The change landed in `910dc41`.
- **Supersedes:** the cookie-size clause of ADR 0026. The rest of ADR 0026 stands.
- **Consequences:** a configuration whose scopes push it over the budget is refused at validation, and a login whose per-login scopes push the sealed cookie over the limit is refused at `begin_login`, rather than failing at the callback.
- **Verification:** `configured_scopes_count_towards_the_login_cookie_test` (`test/hellhound/unit_test.gleam`) refuses a configuration whose scopes exceed the budget, and `login_cookie_too_large_for_a_browser_is_refused_test` (`test/hellhound_sealed_login_test.gleam`) refuses an oversized per-login cookie at `begin_login`.
- **Rejected alternatives:** leaving the scopes out of the cookie: the code exchange needs the requested scopes when the token response omits `scope` (RFC 6749 §5.1).
