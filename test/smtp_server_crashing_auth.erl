%% A gen_smtp_server_session callback module whose handle_AUTH/4 crashes with
%% the password in its exit reason: it throws for the user "thrower", and
%% raises an error for any other. Everything else is smtp_server_example.
-module(smtp_server_crashing_auth).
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
    handle_AUTH/4,
    handle_STARTTLS/1,
    handle_info/2,
    handle_error/3,
    code_change/3,
    terminate/2
]).

init(Hostname, SessionCount, Address, Options) ->
    smtp_server_example:init(Hostname, SessionCount, Address, Options).
handle_HELO(Hostname, State) -> smtp_server_example:handle_HELO(Hostname, State).
handle_EHLO(Hostname, Extensions, State) ->
    smtp_server_example:handle_EHLO(Hostname, Extensions, State).
handle_MAIL(From, State) -> smtp_server_example:handle_MAIL(From, State).
handle_MAIL_extension(Extension, State) ->
    smtp_server_example:handle_MAIL_extension(Extension, State).
handle_RCPT(To, State) -> smtp_server_example:handle_RCPT(To, State).
handle_RCPT_extension(Extension, State) ->
    smtp_server_example:handle_RCPT_extension(Extension, State).
handle_DATA(From, To, Data, State) -> smtp_server_example:handle_DATA(From, To, Data, State).
handle_RSET(State) -> smtp_server_example:handle_RSET(State).
handle_VRFY(Address, State) -> smtp_server_example:handle_VRFY(Address, State).
handle_other(Verb, Args, State) -> smtp_server_example:handle_other(Verb, Args, State).
handle_AUTH(_Type, <<"thrower">>, Password, _State) -> throw({bad_password, Password});
handle_AUTH(_Type, _Username, Password, _State) -> error({bad_password, Password}).
handle_STARTTLS(State) -> smtp_server_example:handle_STARTTLS(State).
handle_info(Info, State) -> smtp_server_example:handle_info(Info, State).
handle_error(Kind, Details, State) -> smtp_server_example:handle_error(Kind, Details, State).
code_change(OldVsn, State, Extra) -> smtp_server_example:code_change(OldVsn, State, Extra).
terminate(Reason, State) -> smtp_server_example:terminate(Reason, State).
