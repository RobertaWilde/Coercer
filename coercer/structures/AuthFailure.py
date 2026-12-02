#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File name          : AuthFailure.py
# Author             : p0dalirius
# Date created       : 3 Dec 2025

import errno
import re
import socket
from enum import Enum


class AuthenticationMethod(str, Enum):
    """Authentication mechanisms supported by the SMB/DCERPC transports."""

    AUTO = "auto"
    NEGOTIATE = "auto"
    DEFAULT = "auto"
    NTLM = "ntlm"
    KERBEROS = "kerberos"

    @classmethod
    def from_string(cls, value):
        if isinstance(value, cls):
            return value
        if value is None:
            return cls.AUTO

        normalized = str(value).strip().lower().replace("_", "-")
        aliases = {
            "": cls.AUTO,
            "auto": cls.AUTO,
            "default": cls.AUTO,
            "negotiate": cls.AUTO,
            "automatic": cls.AUTO,
            "ntlm": cls.NTLM,
            "ntlmv1": cls.NTLM,
            "ntlmv2": cls.NTLM,
            "ntlmssp": cls.NTLM,
            "kerberos": cls.KERBEROS,
            "krb5": cls.KERBEROS,
        }
        if normalized not in aliases:
            raise ValueError("Unknown authentication method '%s'" % value)
        return aliases[normalized]


class AuthFailureCategory(str, Enum):
    """Reason why an authentication attempt failed.

    UNKNOWN is intentionally distinct from CREDENTIALS: an unrecognised error
    must never be presented as a bad password.
    """

    PROTOCOL = "protocol"
    CREDENTIALS = "credentials"
    CREDENTIAL = "credentials"
    PERMISSION = "permission"
    TIMEOUT = "timeout"
    TIMED_OUT = "timeout"
    UNKNOWN = "unknown"
    UNCLASSIFIED = "unknown"

    @classmethod
    def from_string(cls, value):
        if isinstance(value, cls):
            return value
        if value is None:
            return cls.UNKNOWN

        normalized = str(value).strip().lower().replace("-", "_")
        aliases = {
            "protocol": cls.PROTOCOL,
            "transport": cls.PROTOCOL,
            "connection": cls.PROTOCOL,
            "credentials": cls.CREDENTIALS,
            "credential": cls.CREDENTIALS,
            "authentication": cls.CREDENTIALS,
            "auth": cls.CREDENTIALS,
            "permission": cls.PERMISSION,
            "permissions": cls.PERMISSION,
            "authorization": cls.PERMISSION,
            "authorisation": cls.PERMISSION,
            "access": cls.PERMISSION,
            "timeout": cls.TIMEOUT,
            "time_out": cls.TIMEOUT,
            "timed_out": cls.TIMEOUT,
            "unknown": cls.UNKNOWN,
            "indeterminate": cls.UNKNOWN,
            "unclassified": cls.UNKNOWN,
        }
        if normalized not in aliases:
            return cls.UNKNOWN
        return aliases[normalized]

    def __str__(self):
        return self.value


# Convenient aliases used by callers that prefer a different name.
AuthFailureReason = AuthFailureCategory
AuthFailureType = AuthFailureCategory
AuthErrorCategory = AuthFailureCategory


_TIMEOUT_TOKENS = (
    "timeout",
    "timed out",
    "time out",
    "timeouterror",
    "socket.timeout",
    "etimedout",
    "wsaetimedout",
    "status_io_timeout",
    "operation timed out",
    "deadline exceeded",
    "did not respond in time",
)

_PROTOCOL_TOKENS = (
    "connection refused",
    "connection reset",
    "connection aborted",
    "connection error",
    "connectionerror",
    "connectionrefusederror",
    "connectionreseterror",
    "connectionabortederror",
    "brokenpipeerror",
    "connection closed",
    "forcibly closed",
    "actively refused",
    "no connection could be made",
    "broken pipe",
    "eof",
    "no route to host",
    "network is unreachable",
    "network unreachable",
    "host is unreachable",
    "host unreachable",
    "name or service not known",
    "nodename nor servname",
    "getaddrinfo",
    "gaierror",
    "temporary failure in name resolution",
    "name resolution",
    "socket not connected",
    "transport",
    "dcerpc",
    "nca_s_",
    "nca_s_unk_if",
    "abstract_syntax_not_supported",
    "unknown dce rpc packet type",
    "bind context",
    "binding",
    "rpc_s_invalid_binding",
    "rpc_s_invalid_net_addr",
    "rpc_s_protseq_not_supported",
    "rpc_s_protocol_error",
    "rpc_x_bad_stub_data",
    "bad stub data",
    "status_invalid_parameter",
    "rpc_s_server_unavailable",
    "rpc server is unavailable",
    "rpc server unavailable",
    "no logon servers",
    "nt_status_rpc_protocol_error",
    "protocol",
    "unsupported protocol",
    "protocol version",
    "status_not_supported",
    "status_invalid_device_request",
    "status_pipe_disconnected",
    "status_object_name_not_found",
    "status_bad_network_name",
    "status_bad_netpath",
    "status_invalid_name",
    "error_bad_netpath",
    "error_invalid_name",
    "network path was not found",
    "authentication type not recognized",
    "authentication mechanism",
    "auth mechanism",
    "mechanism not supported",
    "unsupported authentication",
    "unknown authentication",
    "not listening",
    "smb dialect",
    "no common protocol",
    "server does not speak",
)

_PERMISSION_TOKENS = (
    "access denied",
    "access is denied",
    "access_denied",
    "status_access_denied",
    "rpc_s_access_denied",
    "permission denied",
    "permission_denied",
    "permissionerror",
    "not permitted",
    "operation not permitted",
    "not authorized",
    "not authorised",
    "unauthorized",
    "unauthorised",
    "insufficient access",
    "insufficient privilege",
    "privilege not held",
    "privilege_not_held",
    "status_privilege_not_held",
    "logon type not granted",
    "status_logon_type_not_granted",
    "eacces",
    "eperm",
)

_CREDENTIAL_TOKENS = (
    "logon failure",
    "logon failed",
    "login failure",
    "login failed",
    "logon_failure",
    "login_failure",
    "status_logon_failure",
    "status_wrong_password",
    "status_no_such_user",
    "status_account_disabled",
    "status_account_locked_out",
    "status_account_expired",
    "status_password_expired",
    "status_password_must_change",
    "status_trusted_relationship_failure",
    "status_account_restriction",
    "wrong password",
    "incorrect password",
    "invalid password",
    "bad password",
    "invalid credential",
    "bad credential",
    "wrong credential",
    "invalid user",
    "unknown user",
    "no such user",
    "account disabled",
    "account locked",
    "account expired",
    "password expired",
    "password must change",
    "trust relationship",
    "authentication failed",
    "authentication failure",
    "authenticate failed",
    "auth failed",
    "auth failure",
    "could not authenticate",
    "krb_",
    "kdc_err",
    "preauth",
    "principal unknown",
    "invalid principal",
    "credential",
    "username or password",
    "bad username",
    "bad user name",
    "the user name or password is incorrect",
)

_MECHANISM_NEGOTIATION_TOKENS = (
    "authentication type not recognized",
    "authentication mechanism",
    "auth mechanism",
    "mechanism not supported",
    "unsupported authentication",
    "unknown authentication",
    "no common authentication",
)

# Windows/NTSTATUS and POSIX values that have an unambiguous meaning.
_CODE_CATEGORIES = {
    0x00000005: AuthFailureCategory.PERMISSION,
    0xC0000022: AuthFailureCategory.PERMISSION,
    0xC000006D: AuthFailureCategory.CREDENTIALS,
    0xC000006E: AuthFailureCategory.CREDENTIALS,
    0xC000006F: AuthFailureCategory.CREDENTIALS,
    0xC0000070: AuthFailureCategory.CREDENTIALS,
    0xC0000071: AuthFailureCategory.CREDENTIALS,
    0xC0000072: AuthFailureCategory.CREDENTIALS,
    0xC000015B: AuthFailureCategory.PERMISSION,
    0xC0000224: AuthFailureCategory.CREDENTIALS,
    0xC0000234: AuthFailureCategory.CREDENTIALS,
    0xC00000CC: AuthFailureCategory.PROTOCOL,
    0xC00000B0: AuthFailureCategory.PROTOCOL,
    0xC000005E: AuthFailureCategory.PROTOCOL,
    0x000006BA: AuthFailureCategory.PROTOCOL,
}


def _append_text(parts, value, seen, depth=0):
    if value is None or depth > 6:
        return
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8", errors="replace")
        except Exception:
            value = repr(value)
    if isinstance(value, str):
        if value:
            parts.append(value)
        return
    if isinstance(value, BaseException):
        if id(value) in seen:
            return
        seen.add(id(value))
        parts.append(value.__class__.__name__)
        parts.append(str(value))
        for arg in getattr(value, "args", ()) or ():
            _append_text(parts, arg, seen, depth + 1)
        for attr in (
            "error_string",
            "message",
            "error_code",
            "error",
            "status",
            "code",
        ):
            try:
                attr_value = getattr(value, attr, None)
            except Exception:
                attr_value = None
            if attr_value is not None and attr_value is not value:
                _append_text(parts, attr_value, seen, depth + 1)
        _append_text(parts, getattr(value, "__cause__", None), seen, depth + 1)
        _append_text(parts, getattr(value, "__context__", None), seen, depth + 1)
        return
    if isinstance(value, (list, tuple, set)):
        for item in value:
            _append_text(parts, item, seen, depth + 1)
        return
    parts.append(str(value))


def _collect_text(error):
    parts = []
    _append_text(parts, error, set())
    return "\n".join(parts)


def _collect_numeric_codes(error):
    codes = set()
    seen = set()

    def visit(value, depth=0):
        if value is None or depth > 6 or id(value) in seen:
            return
        if isinstance(value, BaseException):
            seen.add(id(value))
            for attr in (
                "error_code",
                "error",
                "status",
                "code",
                "winerror",
                "errno",
            ):
                try:
                    attr_value = getattr(value, attr, None)
                except Exception:
                    attr_value = None
                if isinstance(attr_value, int) and not isinstance(attr_value, bool):
                    codes.add(attr_value)
            for arg in getattr(value, "args", ()) or ():
                visit(arg, depth + 1)
            visit(getattr(value, "__cause__", None), depth + 1)
            visit(getattr(value, "__context__", None), depth + 1)
        elif isinstance(value, int) and not isinstance(value, bool):
            codes.add(value)

    visit(error)
    return codes


def _codes_from_text(text):
    codes = set()
    for match in re.finditer(r"(?:0x)?([0-9a-fA-F]{8})", text):
        token = match.group(1)
        # Avoid interpreting ordinary eight-digit numbers as status codes.
        if match.group(0).lower().startswith("0x"):
            codes.add(int(token, 16))
        elif token.lower().startswith(("c", "8")):
            try:
                codes.add(int(token, 16))
            except ValueError:
                pass
    return codes


def classify_auth_failure(error):
    """Classify an authentication failure.

    The classifier deliberately defaults to UNKNOWN. Generic exceptions are
    not interpreted as bad credentials.
    """
    if isinstance(error, AuthFailureCategory):
        return error

    if isinstance(error, (TimeoutError, socket.timeout)):
        return AuthFailureCategory.TIMEOUT
    if isinstance(error, (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return AuthFailureCategory.PROTOCOL
    if isinstance(error, socket.gaierror):
        return AuthFailureCategory.PROTOCOL
    if isinstance(error, PermissionError):
        return AuthFailureCategory.PERMISSION
    if isinstance(error, OSError):
        error_number = getattr(error, "errno", None)
        winerror = getattr(error, "winerror", None)
        if error_number in (errno.ETIMEDOUT, 10060) or winerror == 10060:
            return AuthFailureCategory.TIMEOUT
        if error_number in (
            errno.ECONNREFUSED,
            errno.ECONNRESET,
            errno.EHOSTUNREACH,
            errno.ENETUNREACH,
            errno.ECONNABORTED,
            10061,
            10065,
        ) or winerror in (10061, 10065):
            return AuthFailureCategory.PROTOCOL
        if error_number in (errno.EACCES, errno.EPERM) or winerror == 5:
            return AuthFailureCategory.PERMISSION

    text = _collect_text(error)
    normalized = text.lower()
    compact = normalized.replace("_", " ").replace("-", " ")

    for code in _collect_numeric_codes(error) | _codes_from_text(text):
        if code in _CODE_CATEGORIES:
            return _CODE_CATEGORIES[code]

    if any(token in normalized or token in compact for token in _TIMEOUT_TOKENS):
        return AuthFailureCategory.TIMEOUT
    if any(token in normalized or token in compact for token in _PROTOCOL_TOKENS):
        return AuthFailureCategory.PROTOCOL
    if any(token in normalized or token in compact for token in _PERMISSION_TOKENS):
        return AuthFailureCategory.PERMISSION
    if any(token in normalized or token in compact for token in _CREDENTIAL_TOKENS):
        return AuthFailureCategory.CREDENTIALS

    return AuthFailureCategory.UNKNOWN


def classify_authentication_failure(error):
    return classify_auth_failure(error)


def classify_failure(error):
    return classify_auth_failure(error)


def is_authentication_mechanism_error(error):
    """Return True when the peer rejected the authentication mechanism itself."""
    normalized = _collect_text(error).lower()
    return any(token in normalized for token in _MECHANISM_NEGOTIATION_TOKENS)


class AuthenticationFailureClassifier(object):
    """Small object wrapper for callers that prefer a classifier instance."""

    @staticmethod
    def classify(error):
        return classify_auth_failure(error)


AuthFailureClassifier = AuthenticationFailureClassifier


class AuthResult(object):
    """Result of one authentication attempt, including its failure category."""

    def __init__(
        self,
        success,
        method=None,
        category=None,
        error=None,
        target=None,
        detail=None,
        offered_methods=None,
    ):
        self.success = bool(success)
        self.method = AuthenticationMethod.from_string(method)
        if self.success:
            self.category = None
        else:
            if category is None:
                category = classify_auth_failure(error)
            self.category = AuthFailureCategory.from_string(category)
        self.error = error
        self.target = target
        self.detail = detail if detail is not None else (str(error) if error is not None else "")
        self.offered_methods = list(offered_methods or [])

    @classmethod
    def success_result(cls, method=None, target=None, offered_methods=None):
        return cls(True, method=method, target=target, offered_methods=offered_methods)

    @classmethod
    def failure_result(cls, error, method=None, target=None, category=None, offered_methods=None):
        return cls(
            False,
            method=method,
            category=category,
            error=error,
            target=target,
            offered_methods=offered_methods,
        )

    @property
    def reason(self):
        return self.category

    @property
    def classification(self):
        return self.category

    @property
    def failure_category(self):
        return self.category

    @property
    def category_name(self):
        return self.category.value if self.category is not None else None

    def __bool__(self):
        return self.success

    def to_dict(self):
        return {
            "success": self.success,
            "method": self.method.value,
            "category": self.category.value if self.category is not None else None,
            "reason": self.category.value if self.category is not None else None,
            "target": self.target,
            "detail": self.detail,
        }

    def summary(self):
        if self.success:
            return "authentication succeeded (method=%s)" % self.method.value
        target = " target=%r" % self.target if self.target is not None else ""
        return "authentication failed (category=%s, method=%s%s)" % (
            self.category.value,
            self.method.value,
            target,
        )

    def __str__(self):
        return self.summary()


AuthenticationResult = AuthResult
AuthOutcome = AuthResult
AuthFailureResult = AuthResult
AuthFailureClassification = AuthFailureCategory
AuthenticationFailureCategory = AuthFailureCategory
