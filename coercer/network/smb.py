#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File name          : smb.py
# Author             : Podalirius (@podalirius_)
# Date created       : 17 Sep 2022


from impacket.dcerpc.v5 import transport
from impacket.smbconnection import (SMB2_DIALECT_002, SMB2_DIALECT_21,
                                    SMB_DIALECT, SessionError, SMBConnection)
from impacket.uuid import uuidtup_to_bin

from coercer.core.Reporter import reporter
from coercer.network.auth import (AuthFailureCategory, AuthResult,
                                  AuthenticationMethod,
                                  authentication_methods_to_try,
                                  classify_auth_failure,
                                  is_authentication_mechanism_error,
                                  negotiate_auth_method)
from coercer.structures import EscapeCodes


def _smb_login(smbClient, credentials, auth_method):
    if auth_method == AuthenticationMethod.KERBEROS:
        smbClient.kerberosLogin(
            credentials.username,
            credentials.password,
            credentials.domain,
            credentials.lmhash,
            credentials.nthash,
            getattr(credentials, "aesKey", None),
            getattr(credentials, "kdcHost", None),
        )
    else:
        smbClient.login(
            user=credentials.username,
            password=credentials.password,
            domain=credentials.domain,
            lmhash=credentials.lmhash,
            nthash=credentials.nthash,
        )


def authenticate_smb(
    credentials,
    target,
    port=445,
    timeout=None,
    auth_method=None,
    offered_methods=None,
):
    """Authenticate over SMB and return a classified AuthResult.

    When ``auth_method`` is auto, the credentials decide the first method
    (Kerberos when Kerberos was requested, NTLM otherwise). A fallback is only
    attempted when the server rejects the authentication mechanism itself.
    """
    if credentials.is_anonymous():
        return AuthResult.success_result(
            method=negotiate_auth_method(
                credentials, auth_method, offered_methods
            )
            or AuthenticationMethod.NTLM,
            target=target,
            offered_methods=offered_methods,
        )

    if timeout is None:
        timeout = getattr(credentials, "timeout", None)

    methods = authentication_methods_to_try(
        credentials, auth_method, offered_methods
    )
    if not methods:
        return AuthResult.failure_result(
            ValueError("No mutually supported authentication method"),
            method=auth_method,
            target=target,
            category=AuthFailureCategory.PROTOCOL,
            offered_methods=offered_methods,
        )

    last_result = None
    for index, method in enumerate(methods):
        smbClient = None
        try:
            connection_kwargs = {
                "remoteName": target,
                "remoteHost": target,
                "sess_port": int(port),
            }
            if timeout is not None:
                connection_kwargs["timeout"] = timeout
            smbClient = SMBConnection(**connection_kwargs)
            _smb_login(smbClient, credentials, method)
        except Exception as error:
            last_result = AuthResult.failure_result(
                error,
                method=method,
                target=target,
                offered_methods=offered_methods,
            )
            if smbClient is not None:
                try:
                    smbClient.close()
                except Exception:
                    pass
            can_fallback = (
                index < len(methods) - 1
                and last_result.category == AuthFailureCategory.PROTOCOL
                and is_authentication_mechanism_error(error)
            )
            if not can_fallback:
                return last_result
        else:
            return AuthResult.success_result(
                method=method,
                target=target,
                offered_methods=offered_methods,
            )

    return last_result


def init_smb_session(args, domain, username, password, address, lmhash, nthash):
    smbClient = SMBConnection(address, args.target_ip, sess_port=int(args.port))
    dialect = smbClient.getDialect()

    dialect_string = "SMBv3.0"
    if dialect == SMB_DIALECT:
        dialect_string = "SMBv1"
    elif dialect == SMB2_DIALECT_002:
        dialect_string = "SMBv2.0"
    elif dialect == SMB2_DIALECT_21:
        dialect_string = "SMBv2.1"
    reporter.print_info("%s dialect used" % dialect_string, verbose=True)

    if getattr(args, "k", False) is True:
        smbClient.kerberosLogin(
            username,
            password,
            domain,
            lmhash,
            nthash,
            getattr(args, "aesKey", None),
            getattr(args, "dc_ip", None),
        )
    else:
        smbClient.login(username, password, domain, lmhash, nthash)
    if smbClient.isGuestSession() > 0:
        reporter.print_info("GUEST Session Granted", verbose=True)
    else:
        reporter.print_info("USER Session Granted", verbose=True)
    return smbClient


def try_login(
    credentials,
    target,
    port=445,
    timeout=None,
    auth_method=None,
    offered_methods=None,
    return_result=False,
):
    """Documentation for try_login"""
    result = authenticate_smb(
        credentials=credentials,
        target=target,
        port=port,
        timeout=timeout,
        auth_method=auth_method,
        offered_methods=offered_methods,
    )

    try:
        credentials.last_auth_result = result
        credentials.last_auth_failure = (
            result if not result.success else None
        )
    except Exception:
        pass

    if not result.success and not credentials.is_anonymous():
        if result.category == AuthFailureCategory.CREDENTIALS:
            reporter.print_error(
                "Could not login as '%s' with these credentials on '%s'."
                % (credentials.username, target)
            )
        else:
            reporter.print_error(
                "Could not authenticate as '%s' on '%s'."
                % (credentials.username, target)
            )
        reporter.print("  | Error: %s" % result.detail)
        reporter.report_auth_failure(
            target=target,
            result=result,
            context="SMB authentication",
        )

    if return_result:
        return result
    return result.success


def try_login_detailed(
    credentials,
    target,
    port=445,
    timeout=None,
    auth_method=None,
    offered_methods=None,
):
    return try_login(
        credentials=credentials,
        target=target,
        port=port,
        timeout=timeout,
        auth_method=auth_method,
        offered_methods=offered_methods,
        return_result=True,
    )


def list_remote_pipes(target, credentials, share="IPC$", maxdepth=-1):
    """
    Function list_remote_pipes(target, credentials, share='IPC$', maxdepth=-1)
    """
    pipes = []
    try:
        smbClient = SMBConnection(target, target, sess_port=int(445))
        # dialect = smbClient.getDialect()
        if negotiate_auth_method(credentials) == AuthenticationMethod.KERBEROS:
            smbClient.kerberosLogin(
                credentials.username,
                credentials.password,
                credentials.domain,
                credentials.lmhash,
                credentials.nthash,
                getattr(credentials, "aesKey", None),
                getattr(credentials, "kdcHost", None),
            )
        else:
            smbClient.login(
                credentials.username,
                credentials.password,
                credentials.domain,
                credentials.lmhash,
                credentials.nthash,
            )
        if smbClient.isGuestSession() > 0:
            reporter.print_info("GUEST Session Granted", debug=True)
        else:
            reporter.print_info("USER Session Granted", debug=True)
    except Exception as e:
        reporter.print_error(e, debug=True)
        return pipes

    # Breadth-first search algorithm to recursively find .extension files
    searchdirs = [""]
    depth = 0
    while len(searchdirs) != 0 and ((depth <= maxdepth) or (maxdepth == -1)):
        depth += 1
        next_dirs = []
        for sdir in searchdirs:
            reporter.print_in_progress("Searching in %s " % sdir, debug=True)
            try:
                for sharedfile in smbClient.listPath(share, sdir + "*", password=None):
                    if sharedfile.get_longname() not in [".", ".."]:
                        if sharedfile.is_directory():
                            reporter.print_in_progress(
                                "Found directory %s/" % sharedfile.get_longname(),
                                debug=True,
                            )
                            next_dirs.append(sdir + sharedfile.get_longname() + "/")
                        else:
                            reporter.print_in_progress(
                                "Found file %s" % sharedfile.get_longname(), debug=True
                            )
                            full_path = sdir + sharedfile.get_longname()
                            pipes.append(full_path)
            except SessionError as e:
                reporter.print_error(e, debug=True)
        searchdirs = next_dirs
        reporter.print_in_progress(
            "Next iteration with %d folders." % len(next_dirs), debug=True
        )
    pipes = sorted(list(set(["\\PIPE\\" + f for f in pipes])), key=lambda x: x.lower())
    return pipes


def can_connect_to_pipe(target, pipe, credentials, targetIp=None):
    """
    Function can_connect_to_pipe(target, pipe, credentials, targetIp=None)
    """
    ncan_target = r"ncacn_np:%s[%s]" % (target, pipe)
    __rpctransport = transport.DCERPCTransportFactory(ncan_target)

    if hasattr(__rpctransport, "set_credentials"):
        __rpctransport.set_credentials(
            username=credentials.username,
            password=credentials.password,
            domain=credentials.domain,
            lmhash=credentials.lmhash,
            nthash=credentials.nthash,
        )

    if negotiate_auth_method(credentials) == AuthenticationMethod.KERBEROS and hasattr(
        __rpctransport, "set_kerberos"
    ):
        __rpctransport.set_kerberos(
            True, kdcHost=getattr(credentials, "kdcHost", None)
        )
    if targetIp is not None:
        __rpctransport.setRemoteHost(targetIp)

    dce = __rpctransport.get_dce_rpc()
    # dce.set_auth_type(RPC_C_AUTHN_WINNT)
    # dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)

    reporter.print_in_progress(
        "Connecting to %s ... " % ncan_target, prefix="         ", end="", verbose=True
    )
    try:
        dce.connect()
    except Exception as e:
        reporter.print(("fail", EscapeCodes.BOLD_BRIGHT_RED), verbose=True)
        reporter.print_error(
            "Something went wrong, check error status => %s" % str(e),
            prefix="         ",
            verbose=True,
        )
        reporter.report_auth_failure(
            target=target,
            error=e,
            method=negotiate_auth_method(credentials),
            context="SMB named pipe connection",
            verbose=True,
        )
        return None
    else:
        reporter.print(("success", EscapeCodes.BOLD_BRIGHT_GREEN), verbose=True)
        return dce


def can_bind_to_interface(target, pipe, credentials, uuid, version, targetIp=None):
    """
    Function can_bind_to_interface(target, pipe, credentials, uuid, version, targetIp=None)
    """
    ncan_target = r"ncacn_np:%s[%s]" % (target, pipe)
    __rpctransport = transport.DCERPCTransportFactory(ncan_target)

    if hasattr(__rpctransport, "set_credentials"):
        __rpctransport.set_credentials(
            username=credentials.username,
            password=credentials.password,
            domain=credentials.domain,
            lmhash=credentials.lmhash,
            nthash=credentials.nthash,
        )

    if negotiate_auth_method(credentials) == AuthenticationMethod.KERBEROS and hasattr(
        __rpctransport, "set_kerberos"
    ):
        __rpctransport.set_kerberos(
            True, kdcHost=getattr(credentials, "kdcHost", None)
        )
    if targetIp is not None:
        __rpctransport.setRemoteHost(targetIp)

    dce = __rpctransport.get_dce_rpc()
    # dce.set_auth_type(RPC_C_AUTHN_WINNT)
    # dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)

    reporter.print_in_progress(
        "Connecting to %s ... " % ncan_target, prefix="         ", end="", verbose=True
    )
    try:
        dce.connect()
    except Exception as e:
        reporter.print(("fail", EscapeCodes.BOLD_BRIGHT_RED), verbose=True)
        reporter.print_error(
            "Something went wrong, check error status => %s" % str(e),
            prefix="         ",
            verbose=True,
        )
        reporter.report_auth_failure(
            target=target,
            error=e,
            method=negotiate_auth_method(credentials),
            context="SMB interface bind",
            verbose=True,
        )
        return False

    reporter.print_in_progress(
        "Binding to <uuid='%s', version='%s'> ... " % (uuid, version),
        prefix="         ",
        end="",
        verbose=True,
    )
    try:
        dce.bind(uuidtup_to_bin((uuid, version)))
    except Exception as e:
        reporter.print(("fail", EscapeCodes.BOLD_BRIGHT_RED), verbose=True)
        reporter.print_error(
            "Something went wrong, check error status => %s" % str(e),
            prefix="         ",
            verbose=True,
        )
        reporter.report_auth_failure(
            target=target,
            error=e,
            method=negotiate_auth_method(credentials),
            context="SMB interface bind",
            verbose=True,
        )
        if "STATUS_PIPE_DISCONNECTED" in str(e):
            # SMB SessionError: STATUS_PIPE_DISCONNECTED()
            return False
        elif "STATUS_OBJECT_NAME_NOT_FOUND" in str(e):
            # SMB SessionError: STATUS_OBJECT_NAME_NOT_FOUND(The object name is not found.)
            return False
        elif "STATUS_ACCESS_DENIED" in str(e):
            # SMB SessionError: STATUS_ACCESS_DENIED({Access Denied} A process has requested access to an object but has not been granted those access rights.)
            return False
        elif "abstract_syntax_not_supported" in str(e):
            # Bind context 1 rejected: provider_rejection; abstract_syntax_not_supported (this usually means the interface isn't listening on the given endpoint)
            return False
        elif "Unknown DCE RPC packet type received" in str(e):
            # Unknown DCE RPC packet type received: 11
            return False
        elif "Authentication type not recognized" in str(e):
            # DCERPC Runtime Error: code: 0x8 - Authentication type not recognized
            return False
        else:
            return True
    else:
        reporter.print(("success", EscapeCodes.BOLD_BRIGHT_GREEN), verbose=True)
        return True
