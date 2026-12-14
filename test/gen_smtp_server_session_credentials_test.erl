%% Client credentials (AUTH initial responses, SASL responses) stay out of the
%% session's log lines, its stop reason and its crash report.
-module(gen_smtp_server_session_credentials_test).

-include_lib("eunit/include/eunit.hrl").

%% logger handler callback
-export([log/2]).

-define(PORT, 9881).
-define(HANDLER, gen_smtp_server_session_credentials_test).
-define(PASSWORD, <<"S3cret-pa55word">>).

credentials_test_() ->
    {foreach, local, fun setup/0, fun cleanup/1,
        [
            {"An AUTH initial response is not logged", fun() ->
                Sock = connect(smtp_server_example),
                Response = base64:encode(<<0, "username", 0, ?PASSWORD/binary>>),
                ?assertMatch(<<"535 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", Response])),
                Logs = logs(),
                ?assertNotEqual(nomatch, binary:match(Logs, <<"AUTH">>)),
                refute_secret(Logs, [?PASSWORD, Response])
            end},
            {"SASL responses to a 334 challenge are not logged", fun() ->
                Sock = connect(smtp_server_example),
                User = base64:encode(<<"username">>),
                Password = base64:encode(?PASSWORD),
                ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, "AUTH LOGIN")),
                ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, User)),
                ?assertMatch(<<"535 ", _/binary>>, cmd(Sock, Password)),
                Logs = logs(),
                ?assertNotEqual(nomatch, binary:match(Logs, <<"SASL response">>)),
                refute_secret(Logs, [?PASSWORD, Password])
            end},
            {"An AUTH line the session cannot decode gets 501 and is not logged", fun() ->
                Sock = connect(smtp_server_example),
                Garbage = <<"!", ?PASSWORD/binary, "!">>,
                ?assertMatch(<<"501 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", Garbage])),
                refute_secret(logs(), [?PASSWORD])
            end},
            {"A SASL response sent after a rejected AUTH is not logged", fun() ->
                %% The client does not wait for a 334, and the AUTH gets 503,
                %% so the response is read as a command line.
                Sock = connect(smtp_server_example),
                Response = base64:encode(<<0, "username", 0, "PaSSw0rd">>),
                ?assertMatch(<<"235 ", _/binary>>, cmd(Sock, ["AUTH PLAIN ", Response])),
                Password = base64:encode(?PASSWORD),
                ok = gen_tcp:send(Sock, ["AUTH LOGIN\r\n", Password, "\r\n"]),
                ?assertMatch(<<"503 ", _/binary>>, reply(Sock)),
                _ = reply(Sock),
                Logs = logs(),
                ?assertNotEqual(nomatch, binary:match(Logs, <<"non-SMTP">>)),
                refute_secret(Logs, [?PASSWORD, Password])
            end}
        ] ++ crash_tests()}.

%% A crash report prints the session's last message. gen_server leaves it out
%% through format_status/1, which OTP calls from release 25.
-if(?OTP_RELEASE >= 25).
crash_tests() ->
    [
        {"A callback crash during AUTH logs no credentials", fun() ->
            Sock = connect(smtp_server_crashing_auth),
            Response = base64:encode(<<0, "username", 0, ?PASSWORD/binary>>),
            ok = gen_tcp:send(Sock, ["AUTH PLAIN ", Response, "\r\n"]),
            ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 2000)),
            Logs = logs(),
            %% The crash is reported, by exception type.
            ?assertNotEqual(nomatch, binary:match(Logs, <<"bad_password">>)),
            refute_secret(Logs, [?PASSWORD, Response])
        end},
        {"A callback crash on a response to 334 logs no credentials", fun() ->
            Sock = connect(smtp_server_crashing_auth),
            Password = base64:encode(?PASSWORD),
            ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, "AUTH LOGIN")),
            ?assertMatch(<<"334 ", _/binary>>, cmd(Sock, base64:encode(<<"username">>))),
            ok = gen_tcp:send(Sock, [Password, "\r\n"]),
            ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 2000)),
            Logs = logs(),
            ?assertNotEqual(nomatch, binary:match(Logs, <<"bad_password">>)),
            refute_secret(Logs, [?PASSWORD, Password])
        end},
        {"A callback throw during AUTH logs no credentials", fun() ->
            Sock = connect(smtp_server_crashing_auth),
            Response = base64:encode(<<0, "thrower", 0, ?PASSWORD/binary>>),
            ok = gen_tcp:send(Sock, ["AUTH PLAIN ", Response, "\r\n"]),
            ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 2000)),
            Logs = logs(),
            ?assertNotEqual(nomatch, binary:match(Logs, <<"bad_password">>)),
            refute_secret(Logs, [?PASSWORD, Response])
        end},
        {"Lines pipelined behind a crashing AUTH are not in the crash report", fun() ->
            Sock = connect(smtp_server_crashing_auth),
            ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "MAIL FROM:<sender@example.com>")),
            ?assertMatch(<<"250 ", _/binary>>, cmd(Sock, "RCPT TO:<rcpt@example.com>")),
            ?assertMatch(<<"354 ", _/binary>>, cmd(Sock, "DATA")),
            Response = base64:encode(<<0, "username", 0, ?PASSWORD/binary>>),
            Pipelined = base64:encode(<<"Another-S3cret">>),
            %% The AUTH crashes the callback while the next line is pending.
            ok = gen_tcp:send(Sock, [
                "Subject: x\r\n\r\nbody\r\n.\r\n",
                ["AUTH PLAIN ", Response, "\r\n"],
                [Pipelined, "\r\n"]
            ]),
            ?assertMatch(<<"250 ", _/binary>>, reply(Sock)),
            ?assertEqual({error, closed}, gen_tcp:recv(Sock, 0, 2000)),
            Logs = logs(),
            ?assertNotEqual(nomatch, binary:match(Logs, <<"bad_password">>)),
            refute_secret(Logs, [?PASSWORD, Response, Pipelined, <<"Another-S3cret">>])
        end}
    ].
-else.
crash_tests() ->
    [].
-endif.

%% The session logs at every level, to this module's handler only.
setup() ->
    {ok, _} = application:ensure_all_started(gen_smtp),
    {ok, #{level := Level}} = logger:get_handler_config(default),
    ok = logger:set_handler_config(default, level, none),
    ok = logger:set_module_level(gen_smtp_server_session, all),
    ok = logger:add_handler(?HANDLER, ?MODULE, #{config => #{pid => self()}}),
    Level.

cleanup(Level) ->
    gen_smtp_server:stop(gen_smtp_server),
    ok = logger:remove_handler(?HANDLER),
    ok = logger:unset_module_level(gen_smtp_server_session),
    ok = logger:set_handler_config(default, level, Level).

log(Event, #{config := #{pid := Pid}}) ->
    Pid ! {log, Event}.

connect(Module) ->
    {ok, _} = gen_smtp_server:start(
        Module,
        [
            {sessionoptions, [{callbackoptions, [{auth, true}]}]},
            {domain, "localhost"},
            {port, ?PORT}
        ]
    ),
    {ok, Sock} = gen_tcp:connect("localhost", ?PORT, [binary, {active, false}, {packet, line}]),
    ?assertMatch(<<"220 ", _/binary>>, reply(Sock)),
    ?assertMatch(<<"250", _/binary>>, cmd(Sock, "EHLO client.example.com")),
    Sock.

%% Everything logged so far, formatted, after a pause for crash reports.
logs() ->
    timer:sleep(300),
    logs(<<>>).

logs(Acc) ->
    receive
        {log, Event} ->
            Text = logger_formatter:format(Event, #{
                template => [msg, " ", meta], single_line => true, chars_limit => unlimited
            }),
            logs(<<Acc/binary, (unicode:characters_to_binary(Text))/binary, "\n">>)
    after 0 -> Acc
    end.

refute_secret(Logs, Secrets) ->
    [?assertEqual({Secret, nomatch}, {Secret, binary:match(Logs, Secret)}) || Secret <- Secrets],
    ok.

%% Sends a line and returns the reply to it.
cmd(Sock, Line) ->
    ok = gen_tcp:send(Sock, [Line, "\r\n"]),
    reply(Sock).

%% Reads one reply, joining the lines of a multi-line one.
reply(Sock) ->
    reply(Sock, <<>>).

reply(Sock, Acc) ->
    {ok, Line} = gen_tcp:recv(Sock, 0, 2000),
    case Line of
        <<_:3/binary, "-", _/binary>> -> reply(Sock, <<Acc/binary, Line/binary>>);
        _ -> <<Acc/binary, Line/binary>>
    end.
