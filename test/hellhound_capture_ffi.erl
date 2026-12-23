%% Capture every logger event and every Hellhound telemetry event while a
%% function runs, for secret-sentinel inspection.
-module(hellhound_capture_ffi).
-export([during/1, contains/1, events/0, defined_events/0, log/2, event/4]).

during(Run) ->
    start(),
    try Run() after stop() end.

start() ->
    case ets:whereis(hellhound_capture) of
        undefined -> ets:new(hellhound_capture, [named_table, public, bag]);
        _ -> ets:delete_all_objects(hellhound_capture)
    end,
    _ = logger:remove_handler(hellhound_capture),
    ok = logger:add_handler(hellhound_capture, ?MODULE, #{level => all}),
    telemetry:detach(hellhound_capture),
    ok = telemetry:attach_many(hellhound_capture, names(), fun ?MODULE:event/4, nil),
    nil.

stop() ->
    _ = logger:remove_handler(hellhound_capture),
    telemetry:detach(hellhound_capture),
    nil.

log(Event, _Config) ->
    Text = iolist_to_binary(logger_formatter:format(Event, #{single_line => true, depth => unlimited, chars_limit => unlimited})),
    ets:insert(hellhound_capture, {log, Text}).

event(Name, Measurements, Meta, _) ->
    ets:insert(hellhound_capture, {telemetry, term_to_binary({Name, Measurements, Meta})}).

%% The names of the telemetry events captured, each once.
events() ->
    lists:usort([dotted(element(1, binary_to_term(Bin))) || {telemetry, Bin} <- ets:tab2list(hellhound_capture)]).

%% The names of the events that hellhound/telemetry defines.
defined_events() ->
    lists:usort([dotted(Name) || Name <- names()]).

%% Every Sinal event that a function of hellhound/telemetry returns, so a new
%% event is captured without being listed here.
names() ->
    Module = hellhound@telemetry,
    Values = [Module:F() || {F, 0} <- Module:module_info(exports), F =/= module_info],
    [element(2, Event) || Event <- Values, is_tuple(Event), element(1, Event) =:= event].

dotted(Name) ->
    iolist_to_binary(lists:join(<<".">>, [atom_to_binary(Part) || Part <- Name])).

%% True when any captured log text or telemetry payload contains `Needle`.
contains(Needle) ->
    lists:any(
        fun({_, Bin}) -> binary:match(Bin, Needle) =/= nomatch end,
        ets:tab2list(hellhound_capture)
    ).
