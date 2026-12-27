import datetime

import pytest

from backends.spidsaml2_validator import (
    Saml2ResponseValidator,
    SPIDValidatorException,
)


def _response(issue_instant_offset):
    issue_instant = (
        datetime.datetime.now(datetime.timezone.utc) + issue_instant_offset
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
        ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
        f' ID="_response" Version="2.0" IssueInstant="{issue_instant}">'
        f'<saml:Assertion ID="_assertion" Version="2.0" IssueInstant="{issue_instant}">'
        "<saml:Issuer>https://idp.example.org</saml:Issuer>"
        "</saml:Assertion>"
        "</samlp:Response>"
    )


def test_validate_issueinstant_accepts_current_assertion():
    validator = Saml2ResponseValidator(
        authn_response=_response(datetime.timedelta(0)), accepted_time_diff=10
    )
    validator.validate_issueinstant()


@pytest.mark.parametrize(
    "offset",
    [
        datetime.timedelta(minutes=-5),
        datetime.timedelta(minutes=5),
        datetime.timedelta(days=-1),
        datetime.timedelta(days=-1, seconds=-2),
        datetime.timedelta(days=1, seconds=2),
    ],
)
def test_validate_issueinstant_rejects_assertion_outside_time_diff(offset):
    validator = Saml2ResponseValidator(
        authn_response=_response(offset), accepted_time_diff=10
    )
    with pytest.raises(SPIDValidatorException):
        validator.validate_issueinstant()
