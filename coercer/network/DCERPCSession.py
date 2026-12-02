#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File name          : DCERPCSession.py
# Author             : Podalirius (@podalirius_)
# Date created       : 15 Sep 2022

from impacket.dcerpc.v5 import transport
from impacket.dcerpc.v5.rpcrt import (RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                                      RPC_C_AUTHN_WINNT)
from impacket.uuid import uuidtup_to_bin

from coercer.core.Reporter import reporter
from coercer.network.auth import (AuthResult, AuthenticationMethod,
                                  negotiate_auth_method)
from coercer.structures import EscapeCodes

try:
    from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_GSS_NEGOTIATE
except ImportError:
    RPC_C_AUTHN_GSS_NEGOTIATE = 9


class DCERPCSession(object):
    """
    Documentation for class DCERPCSession
    """

    __rpctransport = None
    session = None
    target = None

    def __init__(self, credentials, verbose=False):
        super(DCERPCSession, self).__init__()
        self.__verbose = True
        self.credentials = credentials
        self.last_auth_failure = None

    def _report_failure(self, error, context):
        result = AuthResult.failure_result(
            error,
            method=negotiate_auth_method(self.credentials),
            target=self.target,
        )
        self.last_auth_failure = result
        reporter.report_auth_failure(
            target=self.target,
            result=result,
            context=context,
        )
        return result

    def connect_ncacn_ip_tcp(self, target, port, targetIp=None):
        self.target = target
        ncacn_ip_tcp = r"ncacn_ip_tcp:%s[%d]" % (target, port)
        self.__rpctransport = transport.DCERPCTransportFactory(ncacn_ip_tcp)
        auth_method = negotiate_auth_method(self.credentials)
        if auth_method == AuthenticationMethod.KERBEROS and hasattr(
            self.__rpctransport, "set_kerberos"
        ):
            self.__rpctransport.set_kerberos(
                True, kdcHost=getattr(self.credentials, "kdcHost", None)
            )
        self.session = self.__rpctransport.get_dce_rpc()
        self.session.set_credentials(
            self.credentials.username,
            self.credentials.password,
            self.credentials.domain,
            self.credentials.lmhash,
            self.credentials.nthash,
            None,
        )
        self.session.set_auth_type(
            RPC_C_AUTHN_GSS_NEGOTIATE
            if auth_method == AuthenticationMethod.KERBEROS
            else RPC_C_AUTHN_WINNT
        )
        self.session.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)

        reporter.print_in_progress(
            "Connecting to %s ... " % ncacn_ip_tcp, prefix="   ", end="", debug=True
        )
        try:
            self.session.connect()
        except Exception as e:
            reporter.print(("fail", EscapeCodes.BOLD_BRIGHT_RED), debug=True)
            reporter.print_error(
                "Something went wrong, check error status => %s" % str(e),
                prefix="      ",
                debug=True,
            )
            self._report_failure(e, "DCERPC TCP connection")
            return None
        else:
            reporter.print(("success", EscapeCodes.BOLD_BRIGHT_GREEN), debug=True)
        return self.session

    def connect_ncacn_np(self, target, pipe, targetIp=None):
        """ """
        self.target = target
        ncan_target = r"ncacn_np:%s[%s]" % (target, pipe)
        self.__rpctransport = transport.DCERPCTransportFactory(ncan_target)
        auth_method = negotiate_auth_method(self.credentials)

        if hasattr(self.__rpctransport, "set_credentials"):
            self.__rpctransport.set_credentials(
                username=self.credentials.username,
                password=self.credentials.password,
                domain=self.credentials.domain,
                lmhash=self.credentials.lmhash,
                nthash=self.credentials.nthash,
            )

        if auth_method == AuthenticationMethod.KERBEROS and hasattr(
            self.__rpctransport, "set_kerberos"
        ):
            self.__rpctransport.set_kerberos(
                True,
                kdcHost=getattr(self.credentials, "kdcHost", None),
            )
        if targetIp is not None:
            self.__rpctransport.setRemoteHost(targetIp)

        self.session = self.__rpctransport.get_dce_rpc()
        self.session.set_auth_type(
            RPC_C_AUTHN_GSS_NEGOTIATE
            if auth_method == AuthenticationMethod.KERBEROS
            else RPC_C_AUTHN_WINNT
        )
        self.session.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)

        # Connecting to named pipe
        reporter.print_in_progress(
            "Connecting to %s ... " % ncan_target, prefix="   ", end="", debug=True
        )
        try:
            self.session.connect()
        except Exception as e:
            reporter.print(("fail", EscapeCodes.BOLD_BRIGHT_RED), debug=True)
            reporter.print_error(
                "Something went wrong, check error status => %s" % str(e),
                prefix="      ",
                debug=True,
            )
            self._report_failure(e, "DCERPC SMB pipe connection")
            return None
        else:
            reporter.print(("success", EscapeCodes.BOLD_BRIGHT_GREEN), debug=True)
        return self.session

    def bind(self, interface_uuid, interface_version):
        """ """
        # Binding to interface
        reporter.print_in_progress(
            "Binding to interface <uuid='%s', version='%s'> ... "
            % (interface_uuid, interface_version),
            prefix="   ",
            end="",
            debug=True,
        )
        try:
            self.session.bind(uuidtup_to_bin((interface_uuid, interface_version)))
        except Exception as e:
            reporter.print(("fail", EscapeCodes.BOLD_BRIGHT_RED), debug=True)
            reporter.print_error(
                "Something went wrong, check error status => %s" % str(e),
                prefix="      ",
                debug=True,
            )
            self._report_failure(e, "DCERPC interface bind")
            return False
        else:
            reporter.print(("success", EscapeCodes.BOLD_BRIGHT_GREEN), debug=True)
        return True

    def set_verbose(self, value):
        """
        set_verbose(value)

        Sets the current verbosity level
        """
        self.__verbose = value

    def get_verbose(self):
        """
        get_verbose()

        Gets the current verbosity level
        """
        return self.__verbose
