-module(hellhound_unit_ffi).
-export([random_query/1]).

%% Random query-like strings mixing valid and hostile fragments.
random_query(Seed) ->
    rand:seed(exsss, {Seed, Seed * 7, Seed * 13}),
    Parts = [<<"code=">>, <<"state=">>, <<"iss=">>, <<"error=">>, <<"&">>, <<"=">>, <<"%">>, <<"%2">>,
             <<"%41">>, <<"+">>, <<"x">>, <<"abc">>, <<"%00">>, <<"%0A">>, <<"\"">>, <<"&&">>,
             <<"code=a&state=b">>, <<226, 130, 172>>],
    N = rand:uniform(12),
    iolist_to_binary([lists:nth(rand:uniform(length(Parts)), Parts) || _ <- lists:seq(1, N)]).
