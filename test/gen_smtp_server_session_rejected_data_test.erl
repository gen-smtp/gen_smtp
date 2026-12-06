%% A message rejected while it is received (bare newline, size exceeded) is
%% read to its end and discarded: none of it is run as commands.
-module(gen_smtp_server_session_rejected_data_test).

-include_lib("eunit/include/eunit.hrl").

-define(PORT, 9879).
-define(MAX_SIZE, 100).

rejected_data_test_() ->
    {foreach, local, fun setup/0, fun cleanup/1, [
        fun(Sock) ->
            {"After a bare LF, the rest of the message is not run as commands", fun() ->
                start_data(Sock),
                ok = gen_tcp:send(Sock, "Subject: x\nbare LF above\r\n"),
                ?assertEqual({error, timeout}, gen_tcp:recv(Sock, 0, 300)),
                ok = gen_tcp:send(Sock, "MAIL FROM:<other@example.com>\r\nVRFY root\r\n"),
                ?assertEqual({error, timeout}, gen_tcp:recv(Sock, 0, 300)),
                %% One reply, for the whole message.
                ?assertMatch(<<"451 ", _/binary>>, cmd(Sock, ".")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP")),
                %% The session goes on with a new transaction.
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "MAIL FROM:<sender@example.com>"))
            end}
        end,
        fun(Sock) ->
            {"After a bare LF, a command sent with the end of the message is answered", fun() ->
                start_data(Sock),
                ok = gen_tcp:send(Sock, "Subject: x\nbad\r\n.\r\nNOOP\r\n"),
                ?assertMatch(<<"451 ", _/binary>>, reply(Sock)),
                ?assertMatch(<<"250 ", _/binary>>, reply(Sock))
            end}
        end,
        fun(Sock) ->
            {"After a message over the size limit, the rest is not run as commands", fun() ->
                start_data(Sock),
                Body = binary:copy(<<"VRFY root\r\n">>, 4 * ?MAX_SIZE div 11),
                ok = gen_tcp:send(Sock, [<<"Subject: big\r\n\r\n">>, Body]),
                ?assertEqual({error, timeout}, gen_tcp:recv(Sock, 0, 300)),
                ?assertMatch(<<"552 ", _/binary>>, cmd(Sock, ".")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"An end-of-data line split across two reads ends a rejected message", fun() ->
                start_data(Sock),
                ok = gen_tcp:send(Sock, "Subject: x\nbad\r\n"),
                timer:sleep(100),
                ok = gen_tcp:send(Sock, ".\r\n"),
                ?assertMatch(<<"451 ", _/binary>>, reply(Sock)),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"A client that ends a rejected message with <LF>.<LF> gets its 451",
                {timeout, 20, fun() ->
                    start_data(Sock),
                    ok = gen_tcp:send(Sock, "Subject: x\n\nbody\n.\n"),
                    %% It waits for the reply; the session replies once it has
                    %% been quiet for a few seconds, and closes the connection.
                    ?assertMatch(<<"451 ", _/binary>>, reply(Sock, 10000)),
                    ?assertMatch(<<"421 ", _/binary>>, reply(Sock)),
                    ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 2000))
                end}}
        end,
        fun(Sock) ->
            {"A client that goes quiet in a message over the size limit gets its 552",
                {timeout, 20, fun() ->
                    start_data(Sock),
                    Body = binary:copy(<<"VRFY root\r\n">>, 4 * ?MAX_SIZE div 11),
                    ok = gen_tcp:send(Sock, [<<"Subject: big\r\n\r\n">>, Body]),
                    ?assertMatch(<<"552 ", _/binary>>, reply(Sock, 10000)),
                    ?assertMatch(<<"421 ", _/binary>>, reply(Sock)),
                    ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 2000))
                end}}
        end,
        fun(Sock) ->
            {"A message is accepted after a rejected one", fun() ->
                start_data(Sock),
                ?assertMatch(<<"451 ", _/binary>>, cmd(Sock, "Subject: x\nbad\r\n.")),
                start_data(Sock),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "Subject: x\r\n\r\nbody\r\n."))
            end}
        end
    ]}.

setup() ->
    {ok, _} = application:ensure_all_started(gen_smtp),
    {ok, _} = gen_smtp_server:start(
        smtp_server_example,
        [
            {sessionoptions, [{callbackoptions, [{size, ?MAX_SIZE}]}]},
            {domain, "localhost"},
            {port, ?PORT}
        ]
    ),
    {ok, Sock} = gen_tcp:connect("localhost", ?PORT, [binary, {active, false}, {packet, line}]),
    ?assertMatch(<<"220 ", _/binary>>, reply(Sock)),
    ?assertMatch(<<"250", _/binary>>, cmd(Sock, "EHLO client.example.com")),
    Sock.

%% Opens a transaction, up to the 354.
start_data(Sock) ->
    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "MAIL FROM:<sender@example.com>")),
    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "RCPT TO:<rcpt@example.com>")),
    ?assertMatch(<<"354 ", _/binary>>, cmd(Sock, "DATA")).

cleanup(Sock) ->
    gen_tcp:close(Sock),
    gen_smtp_server:stop(gen_smtp_server).

%% Sends a line and returns the reply to it.
cmd(Sock, Line) ->
    ok = send(Sock, [Line, "\r\n"]),
    reply(Sock).

%% Reads one reply, joining the lines of a multi-line one.
reply(Sock) ->
    reply(Sock, 2000).

reply(Sock, Timeout) ->
    reply(Sock, Timeout, <<>>).

reply(Sock, Timeout, Acc) ->
    {ok, Line} = gen_tcp:recv(Sock, 0, Timeout),
    case Line of
        <<_:3/binary, "-", _/binary>> -> reply(Sock, Timeout, <<Acc/binary, Line/binary>>);
        _ -> <<Acc/binary, Line/binary>>
    end.

send(Sock, Data) -> gen_tcp:send(Sock, Data).
