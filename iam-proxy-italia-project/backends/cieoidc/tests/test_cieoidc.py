import time
from types import SimpleNamespace

import pytest
from unittest.mock import patch, MagicMock

from satosa.context import Context
from backends.cieoidc.cieoidc import CieOidcBackend
from backends.cieoidc.utils.exceptions import TrustChainNotFoundError


@pytest.fixture
def minimal_config():
    return {
        "metadata": {
            "openid_relying_party": {
                "client_id": "client123"
            }
        },
        "trust_chain": {
            "config": {
                "httpc_params": {},
                "trust_anchor": ["http://trust-anchor.example.org:5002"]
            }
        },
        "providers": [
            "http://cie-provider.example.org"
        ],
        "endpoints": {
            "test_endpoint": {
                "module": "backends.cieoidc.endpoints.extend_session_endpoint",
                "class": "ExtendSessionHandler",
                "routes": "/extend_session",
                "config": {
                    "httpc_params": {
                        "connection": "false",
                        "session": "6"
                    }
                }
            }
        }
    }


@pytest.fixture
def internal_attributes():
    return {
        "attributes": {
            "username": {
                "oidc": ["preferred_username", "sub"],
                "spid": ["spid_code"]
            },
            "given_name": {
                "oidc": ["given_name"],
                "ldap": ["cn"]
            },
            "family_name": {
                "oidc": ["family_name"],
                "ldap": ["sn"]
            },
            "email": {
                "oidc": ["email"],
                "ldap": ["mail"]
            },
            "fiscal_number": {
                "oidc": ["https://attributes.eid.gov.it/fiscal_number"]
            }
        },
        "template_attributes": {
            "full_name": "{given_name} {family_name}"
        }
    }


@pytest.fixture
def backend(minimal_config, internal_attributes):
    with patch.object(
        CieOidcBackend, "_generate_trust_chains", return_value={}
    ):
        backend = CieOidcBackend(
            callback=MagicMock(),
            internal_attributes=internal_attributes,
            module_config=minimal_config,
            base_url="http://localhost",
            name="test_endpoint"
        )
        return backend


def test_initialization_sets_client_id(backend):
    assert backend._client_id == "client123"


def test_initialization_calls_generate_trust_chains(minimal_config, internal_attributes):
    with patch.object(
        CieOidcBackend, "_generate_trust_chains", return_value={}
    ) as mock_tc:
        CieOidcBackend(
            callback=MagicMock(),
            internal_attributes=internal_attributes,
            module_config=minimal_config,
            base_url="http://localhost",
            name="test_endpoint"
        )
        mock_tc.assert_called_once()


def test_start_auth_without_authorization_endpoint_raises(backend):
    context = Context()
    context.decorate(Context.KEY_TARGET_ENTITYID, "http://cie-provider.example.org/oidc/op")
    with pytest.raises(ValueError):
        backend.start_auth(context, MagicMock())


def test_start_auth_calls_authorization_endpoint(backend):
    mock_auth = MagicMock(return_value="response")
    backend.endpoints["authorization"] = mock_auth

    context = Context()
    context.decorate(Context.KEY_TARGET_ENTITYID, "http://cie-provider.example.org/oidc/op")
    res = backend.start_auth(context, MagicMock())

    mock_auth.assert_called_once()
    assert res == "response"


def test_start_auth_without_provider_redirects_to_disco(backend):
    backend.config["disco_srv"] = "https://iam-proxy-italia.example.org/static/disco.html"
    backend.endpoints["authorization"] = MagicMock()

    res = backend.start_auth(Context(), MagicMock())

    assert res.status == "303 See Other"
    assert res.message.startswith(
        "https://iam-proxy-italia.example.org/static/disco.html?"
    )
    assert "return=http%3A%2F%2Flocalhost%2Ftest_endpoint%2Fdisco" in res.message
    assert "entityID=client123" in res.message
    backend.endpoints["authorization"].assert_not_called()


def test_start_auth_without_provider_and_without_disco_srv_raises(backend):
    backend.config.pop("disco_srv", None)
    with pytest.raises(ValueError, match="disco_srv"):
        backend.start_auth(Context(), MagicMock())


@patch("backends.cieoidc.utils.endpoints_loader.EndpointsLoader")
def test_register_endpoints(mock_loader, backend):
    mock_instance = MagicMock()
    mock_instance.endpoint_instances = {
        "authorization": MagicMock(),
        "token": MagicMock()
    }

    mock_loader.return_value = mock_instance

    backend.register_endpoints()

    assert "" in backend.endpoints


@patch("backends.cieoidc.cieoidc.get_metadata_desc_for_oauth_backend")
def test_get_metadata_desc(mock_meta, backend):
    mock_meta.return_value = "metadata-desc"

    res = backend.get_metadata_desc()

    mock_meta.assert_called_once_with(backend._client_id, backend.config)
    assert res == "metadata-desc"


@patch("backends.cieoidc.cieoidc.get_entity_configurations")
@patch("backends.cieoidc.cieoidc.EntityStatement")
@patch("backends.cieoidc.cieoidc.CieOidcBackend.generate_trust_chain")
def test_generate_trust_chains(
        mock_gen_tc,
        mock_entity_statement,
        mock_get_ec,
        minimal_config,
        internal_attributes,
        backend):
    mock_get_ec.return_value = ["jwt"]
    mock_ec = MagicMock()
    mock_ec.sub = "ta"
    mock_entity_statement.return_value = mock_ec
    mock_gen_tc.return_value = "trust-chain"

    backend = CieOidcBackend(
        callback=MagicMock(),
        internal_attributes=internal_attributes,
        module_config=minimal_config,
        base_url="http://localhost",
        name="cie"
    )

    trust_chains = backend.trust_chain
    print(trust_chains)

    mock_ec.validate_by_itself.assert_called_once()
    assert trust_chains["http://cie-provider.example.org"] == "trust-chain"


@patch("backends.cieoidc.cieoidc.TrustChainBuilder")
def test_generate_trust_chain(mock_tcb):
    mock_tc = MagicMock()
    mock_tcb.return_value = mock_tc
    trust_anchor_ec = MagicMock()
    trust_anchor_ec.sub = "ta"

    res = CieOidcBackend.generate_trust_chain(
        trust_anchor_ec,
        "https://cie-provider.example.org",
        httpc_params={}
    )
    mock_tc.start.assert_called_once()
    mock_tc.apply_metadata_policy.assert_called_once()
    assert res == mock_tc


PROVIDER = "http://cie-provider.example.org"


def _statement(seconds_left, **attributes):
    return SimpleNamespace(payload={"exp": int(time.time()) + seconds_left}, **attributes)


def _chain(seconds_left):
    return SimpleNamespace(subject_configuration=_statement(seconds_left))


def test_valid_trust_chain_is_reused(backend):
    chain = _chain(3600)
    backend._add_to_dict(backend.trust_chain, PROVIDER, chain)
    resolver = backend._trust_chain_resolver

    with patch.object(CieOidcBackend, "generate_trust_chain") as generate:
        assert PROVIDER in resolver
        assert resolver.get_or_build(PROVIDER) is chain
        assert resolver.get_or_build(PROVIDER + "/") is chain

    generate.assert_not_called()


def test_expired_trust_chain_is_built_again(backend):
    backend._add_to_dict(backend.trust_chain, PROVIDER, _chain(-1))
    resolver = backend._trust_chain_resolver
    fresh = _chain(3600)

    with patch.object(CieOidcBackend, "_ensure_trust_anchors", return_value=[MagicMock()]), \
            patch.object(CieOidcBackend, "generate_trust_chain", return_value=fresh) as generate:
        assert PROVIDER not in resolver
        assert PROVIDER + "/" not in resolver
        assert resolver.get_or_build(PROVIDER) is fresh
        # both URL variants now point to the new chain
        assert resolver.get_or_build(PROVIDER + "/") is fresh

    generate.assert_called_once()


@patch("backends.cieoidc.cieoidc.get_entity_configurations", return_value=["jwt"])
@patch("backends.cieoidc.cieoidc.EntityStatement")
def test_valid_trust_anchor_is_downloaded_once(mock_entity_statement, mock_get_ec, backend):
    anchor = _statement(3600, validate_by_itself=MagicMock())
    mock_entity_statement.return_value = anchor

    assert backend._ensure_trust_anchors() == [anchor]
    assert backend._ensure_trust_anchors() == [anchor]

    mock_get_ec.assert_called_once()


@patch("backends.cieoidc.cieoidc.get_entity_configurations", return_value=["jwt"])
@patch("backends.cieoidc.cieoidc.EntityStatement")
def test_only_expired_trust_anchor_is_downloaded_again(mock_entity_statement, mock_get_ec, backend):
    expiring, other = "http://trust-anchor.example.org:5002", "http://other-anchor.example.org"
    backend.config["trust_chain"]["config"]["trust_anchor"] = [expiring, other]
    valid = _statement(3600)
    backend._validated_trust_anchors = {expiring: _statement(-1), other: valid}
    fresh = _statement(3600, validate_by_itself=MagicMock())
    mock_entity_statement.return_value = fresh

    assert backend._ensure_trust_anchors() == [fresh, valid]

    mock_get_ec.assert_called_once_with(expiring, httpc_params={})
    fresh.validate_by_itself.assert_called_once()


@patch("backends.cieoidc.cieoidc.get_entity_configurations", side_effect=ConnectionError)
def test_expired_trust_anchor_is_not_used_when_unreachable(mock_get_ec, backend):
    url = "http://trust-anchor.example.org:5002"
    backend._validated_trust_anchors = {url: _statement(-1)}

    with pytest.raises(TrustChainNotFoundError, match="No valid Trust Anchors"):
        backend._ensure_trust_anchors()
