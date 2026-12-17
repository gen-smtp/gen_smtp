%% Commands pipelined after the end of message data (RFC 2920).
-module(gen_smtp_server_session_pipelining_test).

-include_lib("eunit/include/eunit.hrl").

-define(PORT, 9880).

pipelining_test_() ->
    {foreach, local, fun setup/0, fun cleanup/1, [
        fun(Sock) ->
            {"Each command in the packet that ends a message is answered", fun() ->
                start_data(Sock),
                ok = gen_tcp:send(Sock, [
                    "Subject: one\r\n\r\nfirst\r\n.\r\n",
                    "MAIL FROM:<second@example.com>\r\n",
                    "RCPT TO:<rcpt@example.com>\r\n",
                    "DATA\r\n"
                ]),
                ?assertMatch(
                    [<<"250 ", _/binary>>, <<"250 ", _/binary>>, <<"250 ", _/binary>>, <<"354 ", _/binary>>],
                    replies(Sock, 4)
                ),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "Subject: two\r\n\r\nsecond\r\n."))
            end}
        end,
        fun(Sock) ->
            {"NOOP and QUIT in the packet that ends a message get 250, 250, 221", fun() ->
                start_data(Sock),
                ok = gen_tcp:send(Sock, "Subject: x\r\n\r\nbody\r\n.\r\nNOOP\r\nQUIT\r\n"),
                ?assertMatch(
                    [<<"250 ", _/binary>>, <<"250 ", _/binary>>, <<"221 ", _/binary>>],
                    replies(Sock, 3)
                ),
                ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 2000))
            end}
        end,
        fun(Sock) ->
            {"A command split across packets after the end of a message is completed", fun() ->
                start_data(Sock),
                ok = gen_tcp:send(Sock, "Subject: x\r\n\r\nbody\r\n.\r\nMAIL FROM:<second@exa"),
                ?assertMatch(<<"250 ", _/binary>>, reply(Sock)),
                ok = gen_tcp:send(Sock, "mple.com>\r\n"),
                ?assertMatch(<<"250 ", _/binary>>, reply(Sock)),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "RCPT TO:<rcpt@example.com>"))
            end}
        end,
        fun(Sock) ->
            {"The session is not blocked while it waits for the rest of a split command", fun() ->
                start_data(Sock),
                ok = gen_tcp:send(Sock, "Subject: x\r\n\r\nbody\r\n.\r\nMAIL FROM:<second@exa"),
                ?assertMatch(<<"250 ", _/binary>>, reply(Sock)),
                [Session] = gen_smtp_server:sessions(gen_smtp_server),
                %% Answers system messages meanwhile.
                ?assert(is_tuple(sys:get_state(Session, 1000))),
                ok = gen_tcp:send(Sock, "mple.com>\r\n"),
                ?assertMatch(<<"250 ", _/binary>>, reply(Sock))
            end}
        end,
        fun(Sock) ->
            {"A message sent right after a pipelined DATA is read as the message", fun() ->
                %% Not RFC 2920 conformant (DATA ends a command group), but the
                %% message must still never be read as commands.
                start_data(Sock),
                ok = gen_tcp:send(Sock, [
                    "Subject: one\r\n\r\nfirst\r\n.\r\n",
                    "MAIL FROM:<second@example.com>\r\n",
                    "RCPT TO:<rcpt@example.com>\r\n",
                    "DATA\r\n",
                    "Subject: two\r\n\r\nVRFY root\r\n.\r\n"
                ]),
                ?assertMatch(
                    [
                        <<"250 ", _/binary>>,
                        <<"250 ", _/binary>>,
                        <<"250 ", _/binary>>,
                        <<"354 ", _/binary>>,
                        <<"250 ", _/binary>>
                    ],
                    replies(Sock, 5)
                ),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"Plaintext pipelined after STARTTLS is discarded (CVE-2011-0411)", fun() ->
                start_data(Sock),
                ok = gen_tcp:send(Sock, "Subject: x\r\n\r\nbody\r\n.\r\nSTARTTLS\r\nVRFY root\r\n"),
                ?assertMatch([<<"250 ", _/binary>>, <<"220 ", _/binary>>], replies(Sock, 2)),
                {ok, Tls} = ssl:connect(Sock, [{verify, verify_none}], 5000),
                %% The first reply over TLS is to EHLO, not to the VRFY.
                ?assertMatch(<<"250-", _/binary>>, cmd(Tls, "EHLO client.example.com")),
                ssl:close(Tls)
            end}
        end
    ]}.

setup() ->
    {ok, _} = application:ensure_all_started(gen_smtp),
    {ok, _} = gen_smtp_server:start(
        smtp_server_example,
        [
            {sessionoptions, [
                {tls_options, [
                    {keyfile, "test/fixtures/mx1.example.com-server.key"},
                    {certfile, "test/fixtures/mx1.example.com-server.crt"}
                ]},
                {callbackoptions, [{auth, true}]}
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

replies(Sock, Count) ->
    [reply(Sock) || _ <- lists:seq(1, Count)].

%% Sends a line and returns the reply to it.
cmd(Sock, Line) ->
    ok = send(Sock, [Line, "\r\n"]),
    reply(Sock).

%% Reads one reply, joining the lines of a multi-line one.
reply(Sock) ->
    reply(Sock, <<>>).

reply(Sock, Acc) ->
    {ok, Line} = recv(Sock),
    case Line of
        <<_:3/binary, "-", _/binary>> -> reply(Sock, <<Acc/binary, Line/binary>>);
        _ -> <<Acc/binary, Line/binary>>
    end.

send(Sock, Data) when is_port(Sock) -> gen_tcp:send(Sock, Data);
send(Sock, Data) -> ssl:send(Sock, Data).

recv(Sock) when is_port(Sock) -> gen_tcp:recv(Sock, 0, 2000);
recv(Sock) -> ssl:recv(Sock, 0, 2000).
