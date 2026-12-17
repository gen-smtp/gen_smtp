%% With allow_bare_newlines set to fix or strip, bare CRs and LFs are fixed or
%% stripped in the message, but only <CRLF>.<CRLF>, as received, ends it.
%% Otherwise a sequence that becomes <CRLF>.<CRLF> once fixed or stripped
%% would end the message, and the session would run what follows as
%% commands (SMTP smuggling).
-module(gen_smtp_server_session_bare_newline_test).

-include_lib("eunit/include/eunit.hrl").

-define(PORT, 9882).
-define(SMUGGLED, <<"MAIL FROM:<spoofed@example.com>\r\nRCPT TO:<rcpt@example.com>\r\nDATA\r\n">>).

bare_newline_test_() ->
    [
        mode_tests(fix, [
            {"<LF>.<LF> does not end the message", <<"\n.\n">>},
            {"<CR>.<CR> does not end the message", <<"\r.\r">>},
            {"<LF>.<CRLF> does not end the message", <<"\n.\r\n">>}
        ]),
        mode_tests(strip, [
            {"<CRLF><LF>.<CRLF> does not end the message", <<"\r\n\n.\r\n">>},
            {"<CRLF><CR>.<CRLF> does not end the message", <<"\r\n\r.\r\n">>},
            {"<CRLF>.<CR><CRLF> does not end the message", <<"\r\n.\r\r\n">>}
        ]),
        mode_tests(ignore, [
            {"<LF>.<LF> does not end the message", <<"\n.\n">>}
        ]),
        {foreach, local, fun() -> setup(fix) end, fun cleanup/1, [
            fun(Sock) ->
                {"fix: bare newlines in the message are fixed", fun() ->
                    start_data(Sock),
                    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "Subject: x\n\nbody\rline\r\n.")),
                    ?assertEqual(<<"Subject: x\r\n\r\nbody\r\nline">>, data())
                end}
            end,
            fun(Sock) ->
                {"fix: a CRLF split across two reads is kept", fun() ->
                    start_data(Sock),
                    ok = gen_tcp:send(Sock, "Subject: x\r"),
                    timer:sleep(100),
                    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "\n\r\nbody\r\n.")),
                    ?assertEqual(<<"Subject: x\r\n\r\nbody">>, data())
                end}
            end,
            fun(Sock) ->
                {"fix: a client that ends its message with <LF>.<LF> gets 451",
                    {timeout, 20, fun() ->
                        start_data(Sock),
                        ok = gen_tcp:send(Sock, "Subject: x\n\nbody\n.\n"),
                        ?assertEqual(<<"451 Message must end with <CRLF>.<CRLF>\r\n">>, reply(Sock, 10000)),
                        ?assertMatch(<<"421 ", _/binary>>, reply(Sock)),
                        ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 2000)),
                        ?assertEqual(
                            none,
                            receive
                                {data, _} -> more
                            after 0 -> none
                            end
                        )
                    end}}
            end,
            fun(Sock) ->
                {"fix: a client that pauses in its message is not cut off",
                    {timeout, 20, fun() ->
                        start_data(Sock),
                        ok = gen_tcp:send(Sock, "Subject: x\n\nbody\r\n"),
                        timer:sleep(7000),
                        ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, ".")),
                        ?assertEqual(<<"Subject: x\r\n\r\nbody">>, data())
                    end}}
            end
        ]},
        {foreach, local, fun() -> setup(ignore, [{data_stall_timeout, 500}]) end, fun cleanup/1, [
            fun(Sock) ->
                {"ignore: a client that pauses after <LF>.<LF> is told how a message ends", fun() ->
                    start_data(Sock),
                    ok = gen_tcp:send(Sock, "Subject: x\n\nbody\n.\n"),
                    %% One quiet second, then data_stall_timeout (500 ms).
                    ?assertEqual(<<"451 Message must end with <CRLF>.<CRLF>\r\n">>, reply(Sock, 3000)),
                    ?assertMatch(<<"421 ", _/binary>>, reply(Sock)),
                    ?assertEqual({error, data_rejected, bad_end_of_data}, error_report())
                end}
            end
        ]},
        {foreach, local, fun() -> setup(false, [{data_stall_timeout, 500}]) end, fun cleanup/1, [
            fun(Sock) ->
                {"false: a rejected message the client doesn't end is answered after data_stall_timeout", fun() ->
                    start_data(Sock),
                    ok = gen_tcp:send(Sock, "Subject: x\n\nbody\n.\n"),
                    ?assertEqual(<<"451 Bare newline detected\r\n">>, reply(Sock, 2000)),
                    ?assertMatch(<<"421 ", _/binary>>, reply(Sock)),
                    ?assertEqual({error, data_rejected, bare_neline}, error_report())
                end}
            end
        ]},
        {foreach, local, fun() -> setup(false) end, fun cleanup/1, [
            fun(Sock) ->
                {"false: a bare LF in a command sent with the end of a message is not in the message", fun() ->
                    start_data(Sock),
                    ok = gen_tcp:send(Sock, "Subject: x\r\n\r\nbody\r\n.\r\nNOOP\n"),
                    ?assertEqual(<<"250 queued\r\n">>, reply(Sock)),
                    ?assertEqual(<<"250 Ok\r\n">>, reply(Sock)),
                    ?assertEqual(<<"Subject: x\r\n\r\nbody">>, data())
                end}
            end
        ]},
        {foreach, local, fun() -> setup(strip) end, fun cleanup/1, [
            fun(Sock) ->
                {"strip: bare newlines in the message are stripped", fun() ->
                    start_data(Sock),
                    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "Subject: x\r\n\r\nbody\nline\r\n.")),
                    ?assertEqual(<<"Subject: x\r\n\r\nbodyline">>, data())
                end}
            end
        ]}
    ].

%% For each {Name, Ending}: a message whose body is followed by Ending and
%% then by commands is still one message, which ends at <CRLF>.<CRLF> and
%% holds the commands; none of them gets a reply.
mode_tests(Mode, Cases) ->
    {foreach, local, fun() -> setup(Mode) end, fun cleanup/1, [
        fun(Sock) ->
            {atom_to_list(Mode) ++ ": " ++ Name, fun() ->
                start_data(Sock),
                ok = gen_tcp:send(Sock, [<<"Subject: x\r\n\r\nbody">>, Ending, ?SMUGGLED]),
                ?assertEqual({error, timeout}, gen_tcp:recv(Sock, 0, 300)),
                ?assertMatch(<<"250 queued\r\n">>, cmd(Sock, ".")),
                ?assertNotEqual(nomatch, binary:match(data(), <<"MAIL FROM:<spoofed@example.com>">>)),
                ?assertEqual(<<"250 Ok\r\n">>, cmd(Sock, "NOOP")),
                ?assertEqual(
                    none,
                    receive
                        {data, _} -> more
                    after 0 -> none
                    end
                )
            end}
        end
     || {Name, Ending} <- Cases
    ]}.

setup(Mode) ->
    setup(Mode, []).

setup(Mode, Options) ->
    flush(),
    {ok, _} = application:ensure_all_started(gen_smtp),
    {ok, _} = gen_smtp_server:start(
        smtp_server_capture,
        [
            {sessionoptions, [
                {allow_bare_newlines, Mode},
                {callbackoptions, [{capture, self()}]}
                | Options
            ]},
            {domain, "localhost"},
            {port, ?PORT}
        ]
    ),
    {ok, Sock} = gen_tcp:connect("localhost", ?PORT, [binary, {active, false}, {packet, line}]),
    ?assertMatch(<<"220 ", _/binary>>, reply(Sock)),
    ?assertMatch(<<"250", _/binary>>, cmd(Sock, "EHLO client.example.com")),
    Sock.

cleanup(Sock) ->
    gen_tcp:close(Sock),
    gen_smtp_server:stop(gen_smtp_server).

%% Opens a transaction, up to the 354.
start_data(Sock) ->
    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "MAIL FROM:<sender@example.com>")),
    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "RCPT TO:<rcpt@example.com>")),
    ?assertMatch(<<"354 ", _/binary>>, cmd(Sock, "DATA")).

%% The message the callback module received.
data() ->
    receive
        {data, Data} -> Data
    after 1000 -> error(no_message)
    end.

%% The error the callback module was told about.
error_report() ->
    receive
        {error, _, _} = Error -> Error
    after 1000 -> error(no_error_report)
    end.

%% Drops the messages an earlier test left behind.
flush() ->
    receive
        {data, _} -> flush();
        {error, _, _} -> flush()
    after 0 -> ok
    end.

%% Sends a line and returns the reply to it.
cmd(Sock, Line) ->
    ok = gen_tcp:send(Sock, [Line, "\r\n"]),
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
