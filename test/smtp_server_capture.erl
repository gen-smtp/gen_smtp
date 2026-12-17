%% A minimal gen_smtp_server_session callback module for tests: it accepts
%% every sender and recipient and sends each message it receives to the
%% process given as the callback option `capture', as {data, Data}, and each
%% error reported to handle_error/3 as {error, Kind, Details}.
-module(smtp_server_capture).
-behaviour(gen_smtp_server_session).

-export([
    init/4,
    handle_HELO/2,
    handle_EHLO/3,
    handle_MAIL/2,
    handle_MAIL_extension/2,
    handle_RCPT/2,
    handle_RCPT_extension/2,
    handle_DATA/4,
    handle_RSET/1,
    handle_VRFY/2,
    handle_other/3,
    handle_STARTTLS/1,
    handle_error/3,
    code_change/3,
    terminate/2
]).

init(Hostname, _SessionCount, _Address, Options) ->
    {ok, [Hostname, " ESMTP smtp_server_capture"], proplists:get_value(capture, Options)}.

handle_HELO(_Hostname, Pid) -> {ok, Pid}.
handle_EHLO(_Hostname, Extensions, Pid) -> {ok, Extensions, Pid}.
handle_MAIL(_From, Pid) -> {ok, Pid}.
handle_MAIL_extension(_Extension, _Pid) -> error.
handle_RCPT(_To, Pid) -> {ok, Pid}.
handle_RCPT_extension(_Extension, _Pid) -> error.

handle_DATA(_From, _To, Data, Pid) ->
    Pid ! {data, Data},
    {ok, "queued", Pid}.

handle_RSET(Pid) -> Pid.
handle_VRFY(_Address, Pid) -> {error, "252 VRFY disabled", Pid}.
handle_other(Verb, _Args, Pid) -> {["500 Error: command not recognized : '", Verb, "'"], Pid}.
handle_STARTTLS(Pid) -> Pid.

handle_error(Kind, Details, Pid) ->
    Pid ! {error, Kind, Details},
    {ok, Pid}.
code_change(_OldVsn, Pid, _Extra) -> {ok, Pid}.
terminate(Reason, Pid) -> {ok, Reason, Pid}.
