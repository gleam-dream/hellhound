# hellhound reference consumer

[![CI](https://github.com/gleam-dream/hellhound/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gleam-dream/hellhound/actions/workflows/ci.yml)
[![hellhound on Hex](https://img.shields.io/hexpm/v/hellhound?label=Hex%3A%20hellhound)](https://hex.pm/packages/hellhound)
[![Gleam](https://img.shields.io/badge/Gleam-FFAFF3?logo=gleam&logoColor=000000)](https://gleam.run/)

A separate relying-party application testing Hellhound's public API against a
local test provider. `src/hellhound_reference/usage/` holds one example per topic, and
the README excerpts are taken from it. `src/hellhound_reference/web.gleam` holds
browser routes, `protect.gleam` the route protection, and `browser/` the browser
journey.

```sh
cd consumer && gleam test
```

The design's "Application responsibilities" section states the decisions this
application makes.
