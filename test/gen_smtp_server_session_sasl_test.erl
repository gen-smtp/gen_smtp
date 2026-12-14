%% SASL responses that are malformed, undecodable or cancelled (RFC 4954 §4).
-module(gen_smtp_server_session_sasl_test).

-include_lib("eunit/include/eunit.hrl").

-define(PORT, 9878).

sasl_test_() ->
    {foreach, local, fun setup/0, fun cleanup/1, [
        fun(Sock) ->
            {"An undecodable initial response gets 501", fun() ->
                ?assertMatch(<<"501 5.5.2 ", _/binary>>, cmd(Sock, "AUTH PLAIN !!!not-base64")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP")),
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()]))
            end}
        end,
        fun(Sock) ->
            {"An undecodable response to a 334 challenge gets 501", fun() ->
                ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, "AUTH LOGIN")),
                ?assertMatch(<<"501 5.5.2 ", _/binary>>, cmd(Sock, "!!!not-base64")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"* cancels AUTH LOGIN at the username, and AUTH can be retried", fun() ->
                ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, "AUTH LOGIN")),
                ?assertMatch(<<"501 5.0.0 ", _/binary>>, cmd(Sock, "*")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP")),
                ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, "AUTH LOGIN")),
                ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, base64:encode("username"))),
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, base64:encode("PaSSw0rd")))
            end}
        end,
        fun(Sock) ->
            {"* cancels AUTH LOGIN at the password", fun() ->
                ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, "AUTH LOGIN")),
                ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, base64:encode("username"))),
                ?assertMatch(<<"501 5.0.0 ", _/binary>>, cmd(Sock, "*")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"* cancels AUTH PLAIN after its 334", fun() ->
                ?assertMatch(<<"334", _/binary>>, cmd(Sock, "AUTH PLAIN")),
                ?assertMatch(<<"501 5.0.0 ", _/binary>>, cmd(Sock, "*")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"A PLAIN initial response without NUL separators gets 501", fun() ->
                Malformed = base64:encode(<<"usernamePaSSw0rd">>),
                ?assertMatch(<<"501 5.5.2 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", Malformed])),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"A PLAIN response to 334 without NUL separators gets 501", fun() ->
                ?assertMatch(<<"334", _/binary>>, cmd(Sock, "AUTH PLAIN")),
                Malformed = base64:encode(<<"usernamePaSSw0rd">>),
                ?assertMatch(<<"501 5.5.2 ", _/binary>>, cmd(Sock, Malformed)),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"An empty initial response (=) is read as an empty PLAIN message", fun() ->
                ?assertMatch(<<"501 5.5.2 ", _/binary>>, cmd(Sock, "AUTH PLAIN =")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"A CRAM-MD5 response without a space gets 501", fun() ->
                ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, "AUTH CRAM-MD5")),
                ?assertMatch(<<"501 5.5.2 ", _/binary>>, cmd(Sock, base64:encode("username"))),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"An AUTH LOGIN initial response is the username", fun() ->
                Username = base64:encode("username"),
                ?assertEqual(<<"334 UGFzc3dvcmQ6\r\n">>, cmd(Sock, ["AUTH LOGIN ", Username])),
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, base64:encode("PaSSw0rd")))
            end}
        end,
        fun(Sock) ->
            {"* cancels AUTH LOGIN after an initial response", fun() ->
                Username = base64:encode("username"),
                ?assertEqual(<<"334 UGFzc3dvcmQ6\r\n">>, cmd(Sock, ["AUTH LOGIN ", Username])),
                ?assertMatch(<<"501 5.0.0 ", _/binary>>, cmd(Sock, "*")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"An undecodable AUTH LOGIN initial response gets 501", fun() ->
                ?assertMatch(<<"501 5.5.2 ", _/binary>>, cmd(Sock, "AUTH LOGIN !!!not-base64")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"* as the AUTH LOGIN initial response cancels it", fun() ->
                ?assertMatch(<<"501 5.0.0 ", _/binary>>, cmd(Sock, "AUTH LOGIN *")),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"An empty AUTH LOGIN initial response (=) is an empty username", fun() ->
                ?assertEqual(<<"334 UGFzc3dvcmQ6\r\n">>, cmd(Sock, "AUTH LOGIN =")),
                ?assertMatch(<<"535 ", _/binary>>, cmd(Sock, base64:encode("PaSSw0rd"))),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"An empty username in response to 334 is followed by the password", fun() ->
                ?assertEqual(<<"334 VXNlcm5hbWU6\r\n">>, cmd(Sock, "AUTH LOGIN")),
                ?assertEqual(<<"334 UGFzc3dvcmQ6\r\n">>, cmd(Sock, "")),
                ?assertMatch(<<"535 ", _/binary>>, cmd(Sock, base64:encode("PaSSw0rd"))),
                ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "NOOP"))
            end}
        end,
        fun(Sock) ->
            {"Well-formed PLAIN responses still authenticate", fun() ->
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", plain()]))
            end}
        end,
        fun(Sock) ->
            {"A PLAIN response with an authorization identity still authenticates", fun() ->
                ?assertMatch(<<"334", _/binary>>, cmd(Sock, "AUTH PLAIN")),
                Response = base64:encode(<<"authzid", 0, "username", 0, "PaSSw0rd">>),
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, Response))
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
