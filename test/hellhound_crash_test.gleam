//// A crash report shows the state and the messages of its process. No process
//// of a client shows a secret there, also while a refresh or a login is under way.

import gleam/dict
import gleam/erlang/atom
import gleam/erlang/process
import gleam/list
import gleam/option.{Some}
import hellhound
import hellhound/config
import hellhound_login_test.{authorize, logged_in, param, settings, start}
import hellhound_store_support as faults
import hellhound_stored_tokens
import hellhound_test_support as support

@external(erlang, "hellhound_crash_ffi", "running")
fn running() -> List(process.Pid)

/// The secrets that a process started since then shows.
@external(erlang, "hellhound_crash_ffi", "holding")
fn holding(before: List(process.Pid), secrets: List(String)) -> List(String)

/// Crash every worker started since then, and count them.
@external(erlang, "hellhound_crash_ffi", "crash")
fn crash(before: List(process.Pid)) -> Int

@external(erlang, "hellhound_crash_ffi", "with_reports")
fn with_reports(run: fn() -> a) -> a

@external(erlang, "hellhound_crash_ffi", "hold")
fn hold(secret: String) -> process.Pid

@external(erlang, "erlang", "send")
fn send(pid: process.Pid, message: atom.Atom) -> atom.Atom

@external(erlang, "hellhound_capture_ffi", "during")
fn capture(run: fn() -> a) -> a

@external(erlang, "hellhound_capture_ffi", "contains")
fn captured(needle: String) -> Bool

pub fn a_crash_shows_no_secret_test() {
  use <- with_reports
  use <- capture
  let provider = support.provider_start(support.Standard)
  support.set_claims(provider, dict.from_list([#("name", "SENTINEL-CLAIM")]))
  let #(store, _) = faults.memory()
  let before = running()
  let assert Ok(key) =
    config.sealing_key(<<"SENTINEL-SEALING-KEY-0123456789A":utf8>>)
  let started = fn() {
    let client =
      settings(provider)
      |> config.with_custody_store(store)
      |> config.with_sealing_key(key)
      |> start
    // The test process must outlive this client.
    let assert Ok(tree) = process.named(client.names.supervisor)
    process.unlink(tree)
    #(client, tree)
  }
  let #(client, tree) = started()
  let session = logged_in(provider, client)
  let tokens = hellhound_stored_tokens.of(client, session)
  let assert Some(refresh_token) = tokens.refresh_token
  let assert Some(id_token) = tokens.id_token
  let secrets = [
    "sentinel-secret",
    "SENTINEL-SEALING-KEY",
    "SENTINEL-CLAIM",
    hellhound.session_reference(session),
    tokens.access_token,
    refresh_token,
    id_token,
  ]
  let seen = process.new_subject()
  support.script(
    provider,
    support.Refresh(refresh_token),
    support.During(
      fn() {
        let shown = holding(before, secrets)
        process.send(seen, #(shown, crash(before)))
      },
      support.Status(503, "x"),
    ),
  )
  process.spawn_unlinked(fn() { hellhound.refresh(client, session) })
  let assert Ok(#(shown, crashed)) = process.receive(seen, 10_000)
  assert shown == []
  assert crashed >= 4
  assert list.filter(secrets, captured) == []

  // The same during the code exchange of a login. The crashed client may still
  // be restarting, so this is another one.
  process.kill(tree)
  let before = running()
  let #(client, tree) = started()
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let url = hellhound.login_url(redirect)
  let callback = authorize(provider, redirect, "SENTINEL-CODE")
  let assert [login_cookie] =
    list.filter_map(callback.headers, fn(header) {
      case header {
        #("cookie", value) -> Ok(value)
        _ -> Error(Nil)
      }
    })
  let login_secrets = [
    "SENTINEL-CODE",
    param(url, "nonce"),
    login_cookie,
    ..secrets
  ]
  support.script(
    provider,
    support.Code("SENTINEL-CODE"),
    support.During(
      fn() {
        let shown = holding(before, login_secrets)
        process.send(seen, #(shown, crash(before)))
      },
      support.Status(503, "x"),
    ),
  )
  process.spawn_unlinked(fn() { hellhound.complete_login(client, callback) })
  let assert Ok(#(shown, crashed)) = process.receive(seen, 10_000)
  assert shown == []
  assert crashed >= 4
  assert list.filter(login_secrets, captured) == []

  // A process that does hold a secret is found both ways.
  let before = running()
  let leaking = hold(refresh_token)
  process.sleep(50)
  assert holding(before, secrets) == [refresh_token]
  send(leaking, atom.create("crash"))
  process.sleep(100)
  assert list.filter(secrets, captured) == [refresh_token]
  process.kill(tree)
  support.provider_stop(provider)
}
