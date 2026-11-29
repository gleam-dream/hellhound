# The login-cookie size bound counts the scopes

<a id="adr-0028"></a>

- **Decision:** the sealed login cookie also holds the requested scopes. Configuration validation counts the configured scopes with the issuer, client id and longest redirect URI in its 2 KiB budget. `begin_login` measures the sealed cookie, per-login scopes included, and refuses one over 4 KiB as `InvalidLoginOption(LoginCookieTooLarge)` before it returns a redirect.
- **Need:** the cookie-size clause of [ADR 0026](0026-pending-logins-live-in-sealed-browser-cookies.md) bounded the issuer, client id and redirect URI only. A long scope list sealed a cookie over the 4 KiB a browser keeps, so `begin_login` returned a redirect and the callback could only fail as `LoginCookieMissing`. The change landed in `910dc41`.
- **Supersedes:** the cookie-size clause of ADR 0026. The rest of ADR 0026 stands.
- **Consequences:** a configuration whose scopes push the budget over 2 KiB is refused at validation, and a login whose per-login scopes push the sealed cookie over 4 KiB is refused at `begin_login`, rather than failing at the callback.
- **Rejected alternatives:** leaving the scopes out of the cookie: the code exchange needs the requested scopes when the token response omits `scope` (RFC 6749 §5.1).
