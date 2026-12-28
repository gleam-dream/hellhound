%% Look for secrets in what the processes of a client hold and in what they
%% log when they crash.
-module(hellhound_crash_ffi).
-export([running/0, holding/2, crash/1, with_reports/1, hold/1]).

running() -> processes().

started_since(Before) ->
    [P || P <- processes() -- Before, P =/= self(), is_process_alive(P)].

%% The secrets that a process started since Before shows in its messages, its
%% dictionary, its stack or its OTP status.
holding(Before, Secrets) ->
    Texts = [shown(P) || P <- started_since(Before)],
    [S || S <- Secrets, lists:any(fun(T) -> binary:match(T, S) =/= nomatch end, Texts)].

shown(P) ->
    Info = process_info(P, [dictionary, messages, current_stacktrace]),
    Status = try sys:get_status(P, 100) catch _:_ -> none end,
    iolist_to_binary(io_lib:format("~0tp ~0tp", [Info, Status])).

%% Make each worker started since Before crash. Supervisors only restart them.
crash(Before) ->
    Workers = [P || P <- started_since(Before), worker(P)],
    [try sys:replace_state(P, fun(_) -> error(boom) end, 100) catch _:_ -> nil end || P <- Workers],
    [exit(P, boom) || P <- Workers],
    timer:sleep(300),
    length(Workers).

worker(P) ->
    case proc_lib:translate_initial_call(P) of
        {supervisor, _, _} -> false;
        _ ->
            Text = iolist_to_binary(io_lib:format("~0p", [proc_lib:initial_call(P)])),
            lists:any(fun(M) -> binary:match(Text, M) =/= nomatch end, [<<"gleam@otp">>, <<"gun">>])
    end.

%% Elixir's logger, which a dependency starts, drops crash reports.
with_reports(Run) ->
    #{filters := Filters} = logger:get_primary_config(),
    ok = logger:set_primary_config(filters, []),
    try Run() after logger:set_primary_config(filters, Filters) end.

%% A process that shows Secret, to prove that the search works.
hold(Secret) ->
    proc_lib:spawn(fun() ->
        put(held, Secret),
        receive crash -> error(boom) end
    end).
