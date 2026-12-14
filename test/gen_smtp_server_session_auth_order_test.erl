%% AUTH command ordering (RFC 4954 §4, RFC 3207 §4.2).
-module(gen_smtp_server_session_auth_order_test).

-include_lib("eunit/include/eunit.hrl").

-define(PORT, 9877).

auth_order_test_() ->
    {foreach, local, fun setup/0, fun cleanup/1, [
        fun(Sock) ->
            {"AUTH after a successful AUTH gets 503", fun() ->
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()])),
                ?assertMatch(<<"503 5.5.1 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()])),
                %% No 334 challenge for a mechanism that would otherwise send one.
                ?assertMatch(<<"503 5.5.1 ", _/binary>>, cmd(Sock, "AUTH LOGIN")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"AUTH after a completed transaction still gets 503", fun() ->
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()])),
                send_message(Sock),
                ?assertMatch(<<"503 5.5.1 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()]))
            end}
        end,
        fun(Sock) ->
            {"AUTH after RSET still gets 503", fun() ->
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()])),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "RSET")),
                ?assertMatch(<<"503 5.5.1 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()]))
            end}
        end,
        fun(Sock) ->
            {"AUTH during a mail transaction gets 503 and leaves the transaction intact", fun() ->
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "MAIL FROM:<sender@example.com>")),
                ?assertMatch(<<"503 5.5.1 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()])),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "RCPT TO:<rcpt@example.com>")),
                ?assertMatch(<<"354 ", _/binary>>, cmd(Sock, "DATA")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "Subject: x\r\n\r\nbody\r\n."))
            end}
        end,
        fun(Sock) ->
            {"AUTH is accepted once RSET ends the mail transaction", fun() ->
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "MAIL FROM:<sender@example.com>")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "RSET")),
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()]))
            end}
        end,
        fun(Sock) ->
            {"A failed AUTH can be retried", fun() ->
                Wrong = base64:encode(<<0, "username", 0, "wrong">>),
                ?assertMatch(<<"535 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", Wrong])),
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()]))
            end}
        end,
        fun(Sock) ->
            {"STARTTLS clears the authenticated state", fun() ->
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()])),
                ?assertMatch(<<"220 ", _/binary>>, cmd(Sock, "STARTTLS")),
                {ok, Tls} = ssl:connect(Sock, [{verify, verify_none}], 5000),
                ?assertMatch(<<"250", _/binary>>, cmd(Tls, "EHLO client.example.com")),
                ?assertMatch(<<"235 ", _/binary>>, cmd(Tls, ["AUTH PLAIN ", plain()])),
                ?assertMatch(<<"503 5.5.1 ", _/binary>>, cmd(Tls, ["AUTH PLAIN ", plain()])),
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

plain() ->
    base64:encode(<<0, "username", 0, "PaSSw0rd">>).

send_message(Sock) ->
    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "MAIL FROM:<sender@example.com>")),
    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "RCPT TO:<rcpt@example.com>")),
    ?assertMatch(<<"354 ", _/binary>>, cmd(Sock, "DATA")),
    ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "Subject: x\r\n\r\nbody\r\n.")).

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
