#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# File name          : auth.py
# Author             : p0dalirius
# Date created       : 3 Dec 2025

from coercer.structures.AuthFailure import (
    AuthErrorCategory,
    AuthFailureCategory,
    AuthFailureClassifier,
    AuthFailureReason,
    AuthFailureType,
    AuthenticationFailureClassifier,
    AuthenticationMethod,
    AuthenticationResult,
    AuthOutcome,
    AuthResult,
    classify_auth_failure,
    classify_authentication_failure,
    classify_failure,
    is_authentication_mechanism_error,
)


def _credential_method(credentials):
    if credentials is None:
        return AuthenticationMethod.AUTO

    requested = getattr(credentials, "auth_method", None)
    if requested is None:
        requested = getattr(credentials, "authentication_method", None)
    if requested is not None:
        return AuthenticationMethod.from_string(requested)

    if getattr(credentials, "doKerberos", False) or getattr(
        credentials, "use_kerberos", False
    ):
        return AuthenticationMethod.KERBEROS
    return AuthenticationMethod.AUTO


def _normalize_offered_methods(offered_methods):
    if offered_methods is None:
        return None

    offered = set()
    if isinstance(offered_methods, (str, AuthenticationMethod)):
        offered_methods = [offered_methods]

    for method in offered_methods:
        normalized = str(method).strip().lower()
        if isinstance(method, AuthenticationMethod):
            normalized = method.value
        if normalized in ("", "auto", "default", "negotiate", "automatic"):
            offered.add(AuthenticationMethod.NTLM)
            offered.add(AuthenticationMethod.KERBEROS)
        elif normalized in ("ntlm", "ntlmv1", "ntlmv2", "ntlmssp"):
            offered.add(AuthenticationMethod.NTLM)
        elif normalized in ("kerberos", "krb5"):
            offered.add(AuthenticationMethod.KERBEROS)
    return offered


def authentication_methods_to_try(
    credentials=None,
    requested_method=None,
    offered_methods=None,
    supported_methods=None,
):
    """Return authentication methods in negotiation order.

    AUTO uses Kerberos first when Kerberos was requested by the caller,
    otherwise NTLM first. An explicit method is tried exclusively.
    """
    requested = AuthenticationMethod.from_string(requested_method)
    if requested != AuthenticationMethod.AUTO:
        candidates = [requested]
    else:
        preferred = _credential_method(credentials)
        if preferred == AuthenticationMethod.KERBEROS:
            candidates = [AuthenticationMethod.KERBEROS, AuthenticationMethod.NTLM]
        else:
            candidates = [AuthenticationMethod.NTLM, AuthenticationMethod.KERBEROS]

    if offered_methods is None:
        offered_methods = supported_methods
    offered = _normalize_offered_methods(offered_methods)
    if offered is None:
        return candidates

    return [method for method in candidates if method in offered]


def negotiate_auth_method(
    credentials=None,
    requested_method=None,
    offered_methods=None,
    prefer=None,
    supported_methods=None,
):
    """Negotiate one authentication method from the credentials and peer offer.

    Returns None when an explicit method was requested but the peer did not
    offer it. For AUTO, the preferred method is returned even when the offer
    list is empty, so callers can still produce a protocol failure.
    """
    requested = AuthenticationMethod.from_string(requested_method)
    if offered_methods is None:
        offered_methods = supported_methods
    offered = _normalize_offered_methods(offered_methods)
    if requested != AuthenticationMethod.AUTO:
        if offered is not None and requested not in offered:
            return None
        return requested

    methods = authentication_methods_to_try(credentials, requested, offered)
    if methods:
        if prefer is not None:
            preferred = AuthenticationMethod.from_string(prefer)
            if preferred in methods:
                return preferred
        return methods[0]

    preferred = _credential_method(credentials)
    if preferred == AuthenticationMethod.AUTO:
        preferred = AuthenticationMethod.NTLM
    if prefer is not None:
        preferred = AuthenticationMethod.from_string(prefer)
    return preferred


negotiate_authentication_method = negotiate_auth_method
select_authentication_method = negotiate_auth_method


def authenticate_with_negotiation(
    login_functions,
    credentials=None,
    target=None,
    requested_method=None,
    offered_methods=None,
):
    """Try login callables in negotiated order.

    ``login_functions`` maps AuthenticationMethod values (or their string
    names) to zero-argument callables. A fallback to the second method is only
    attempted when the first failure is a protocol/mechanism negotiation
    failure; credential and permission failures are returned immediately.
    """
    normalized_functions = {}
    for method, login_function in login_functions.items():
        normalized_functions[AuthenticationMethod.from_string(method)] = login_function

    methods = authentication_methods_to_try(
        credentials, requested_method, offered_methods
    )
    if not methods:
        return AuthResult.failure_result(
            ValueError("No mutually supported authentication method"),
            method=requested_method,
            target=target,
            category=AuthFailureCategory.PROTOCOL,
            offered_methods=offered_methods,
        )

    last_result = None
    for index, method in enumerate(methods):
        login_function = normalized_functions.get(method)
        if login_function is None:
            continue
        try:
            login_function()
        except Exception as error:
            last_result = AuthResult.failure_result(
                error,
                method=method,
                target=target,
                offered_methods=offered_methods,
            )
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

    if last_result is not None:
        return last_result
    return AuthResult.failure_result(
        ValueError("No authentication method could be attempted"),
        method=methods[0],
        target=target,
        category=AuthFailureCategory.UNKNOWN,
        offered_methods=offered_methods,
    )


__all__ = [
    "AuthErrorCategory",
    "AuthFailureCategory",
    "AuthFailureClassifier",
    "AuthFailureReason",
    "AuthFailureType",
    "AuthenticationFailureClassifier",
    "AuthenticationMethod",
    "AuthenticationResult",
    "AuthOutcome",
    "AuthResult",
    "authenticate_with_negotiation",
    "authentication_methods_to_try",
    "classify_auth_failure",
    "classify_authentication_failure",
    "classify_failure",
    "is_authentication_mechanism_error",
    "negotiate_auth_method",
    "negotiate_authentication_method",
    "select_authentication_method",
]
