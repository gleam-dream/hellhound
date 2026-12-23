//// The tokens as the store has them, opened with the client's sealing keys.
//// The library itself gives them out only as a session's access token.

import gleam/bit_array
import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option, Some}
import hellhound
import hellhound/internal/sealed
import hellhound/internal/secure
import hellhound/store

pub type Stored {
  Stored(
    access_token: String,
    refresh_token: Option(String),
    id_token: Option(String),
  )
}

pub fn of(client: hellhound.Client, session: hellhound.Session) -> Stored {
  let key =
    "session:" <> secure.sha256_hex(hellhound.session_reference(session))
  let assert Ok(Some(record)) = store.get(client.custody.port.store, key)
  let assert Ok(plaintext) =
    sealed.open(
      client.custody.keys,
      kind: "hellhound.session.v1",
      key:,
      version: record.version,
      sealed: record.sealed,
    )
  let assert Ok(text) = bit_array.to_string(plaintext)
  let assert Ok(stored) =
    json.parse(text, {
      let token = decode.optional(decode.string)
      use access_token <- decode.field("access_token", decode.string)
      use refresh_token <- decode.field("refresh_token", token)
      use id_token <- decode.field("id_token", token)
      decode.success(Stored(access_token:, refresh_token:, id_token:))
    })
  stored
}
