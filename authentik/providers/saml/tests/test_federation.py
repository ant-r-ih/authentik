"""Federation providers: a provider without an ACS URL that serves its nested SPs"""

from datetime import timedelta
from unittest.mock import patch

from django.contrib.sessions.middleware import SessionMiddleware
from django.test import RequestFactory
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase

from authentik.common.saml.constants import NS_SAML_ASSERTION
from authentik.common.saml.exceptions import CannotHandleAssertion
from authentik.core.models import AuthenticatedSession, Session
from authentik.core.tests.utils import (
    create_test_admin_user,
    create_test_flow,
    dummy_get_response,
)
from authentik.flows.models import FlowDesignation
from authentik.lib.generators import generate_id
from authentik.lib.xml import lxml_from_string
from authentik.providers.saml.api.providers import SAMLProviderViewSet
from authentik.providers.saml.models import (
    SAMLSP,
    SAMLProvider,
    SAMLSession,
    SAMLSessionServiceProvider,
)
from authentik.providers.saml.processors.assertion import AssertionProcessor
from authentik.providers.saml.processors.authn_request_parser import (
    AuthNRequest,
    AuthNRequestParser,
)
from authentik.providers.saml.resolve import (
    build_sp_config,
    q_session_has_logout_target,
    session_logout_target,
)

AGGREGATE = """<?xml version="1.0" encoding="UTF-8"?>
<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
  <md:EntityDescriptor entityID="https://sp1.fed.example.org/shibboleth">
    <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        Location="https://sp1.fed.example.org/acs" index="1"/>
    </md:SPSSODescriptor>
  </md:EntityDescriptor>
  <md:EntityDescriptor entityID="https://sp2.fed.example.org/sp">
    <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        Location="https://sp2.fed.example.org/acs" index="0"/>
    </md:SPSSODescriptor>
  </md:EntityDescriptor>
</md:EntitiesDescriptor>"""

EMPTY_AGGREGATE = """<?xml version="1.0" encoding="UTF-8"?>
<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"/>"""


def authn_request(issuer: str) -> str:
    """A minimal AuthnRequest root from `issuer`"""
    return (
        '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req" Version="2.0">'
        f"<saml:Issuer>{issuer}</saml:Issuer></samlp:AuthnRequest>"
    )


class TestSAMLFederationProvider(APITestCase):
    """Federation providers"""

    def setUp(self) -> None:
        self.user = create_test_admin_user()
        self.client.force_login(self.user)
        self.authorization_flow = create_test_flow(FlowDesignation.AUTHORIZATION)
        self.invalidation_flow = create_test_flow(FlowDesignation.INVALIDATION)

    def _federation(self) -> SAMLProvider:
        provider = SAMLProvider.objects.create(
            name=generate_id(), authorization_flow=self.authorization_flow, acs_url=""
        )
        SAMLSP.objects.create(
            parent=provider,
            name="SP",
            entity_id="https://sp.fed.example.org/sp",
            enabled=True,
            acs_url="https://sp.fed.example.org/acs",
        )
        return provider

    def test_is_federation(self):
        """Only a provider without an ACS URL and with nested SPs is a federation"""
        provider = self._federation()
        self.assertTrue(provider.is_federation)
        single = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=self.authorization_flow,
            acs_url="https://sp.example.org/acs",
        )
        self.assertFalse(single.is_federation)
        empty = SAMLProvider.objects.create(
            name=generate_id(), authorization_flow=self.authorization_flow, acs_url=""
        )
        self.assertFalse(empty.is_federation)

    def test_create_federation(self):
        """Creating a federation provider imports every SP of the aggregate"""
        with patch.object(SAMLProviderViewSet, "_read_file_ref", return_value=AGGREGATE):
            response = self.client.post(
                reverse("authentik_api:samlprovider-create-federation"),
                data={
                    "name": generate_id(),
                    "authorization_flow": str(self.authorization_flow.pk),
                    "invalidation_flow": str(self.invalidation_flow.pk),
                    "file_ref": "aggregate.xml",
                },
                format="json",
            )
        self.assertEqual(response.status_code, 201, response.content)
        self.assertTrue(response.json()["is_federation"])
        provider = SAMLProvider.objects.get(pk=response.json()["pk"])
        self.assertEqual(provider.acs_url, "")
        self.assertEqual(
            set(provider.service_providers.values_list("entity_id", flat=True)),
            {"https://sp1.fed.example.org/shibboleth", "https://sp2.fed.example.org/sp"},
        )

    def test_create_federation_without_sps(self):
        """An aggregate without SPs creates nothing"""
        name = generate_id()
        with patch.object(SAMLProviderViewSet, "_read_file_ref", return_value=EMPTY_AGGREGATE):
            response = self.client.post(
                reverse("authentik_api:samlprovider-create-federation"),
                data={
                    "name": name,
                    "authorization_flow": str(self.authorization_flow.pk),
                    "invalidation_flow": str(self.invalidation_flow.pk),
                    "file_ref": "aggregate.xml",
                },
                format="json",
            )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(SAMLProvider.objects.filter(name=name).exists())

    def test_federation_rejects_own_acs_url(self):
        """A federation provider cannot get an ACS URL of its own"""
        provider = self._federation()
        url = reverse("authentik_api:samlprovider-detail", kwargs={"pk": provider.pk})
        response = self.client.patch(
            url, data={"acs_url": "https://hub.example.org/acs"}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        response = self.client.patch(url, data={"name": "renamed"}, format="json")
        self.assertEqual(response.status_code, 200, response.content)

    def test_import_needs_federation(self):
        """SPs cannot be imported into a provider with an ACS URL of its own"""
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=self.authorization_flow,
            acs_url="https://sp.example.org/acs",
        )
        with patch.object(SAMLProviderViewSet, "_read_file_ref", return_value=AGGREGATE):
            response = self.client.post(
                reverse(
                    "authentik_api:samlprovider-service-providers-apply",
                    kwargs={"pk": provider.pk},
                ),
                data={"file_ref": "aggregate.xml"},
                format="json",
            )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(provider.service_providers.exists())

    def test_unknown_issuer_rejected(self):
        """A federation provider rejects requests from SPs it does not know"""
        provider = self._federation()
        parser = AuthNRequestParser(provider)
        with self.assertRaises(CannotHandleAssertion):
            parser._resolve_request(lxml_from_string(authn_request("https://unknown.example.org")))
        provider.service_providers.update(enabled=False)
        with self.assertRaises(CannotHandleAssertion):
            parser._resolve_request(
                lxml_from_string(authn_request("https://sp.fed.example.org/sp"))
            )

    def test_known_issuer_accepted(self):
        """A federation provider serves its enabled SPs"""
        provider = self._federation()
        _, sp, _, _ = AuthNRequestParser(provider)._resolve_request(
            lxml_from_string(authn_request("https://sp.fed.example.org/sp"))
        )
        self.assertEqual(sp.entity_id, "https://sp.fed.example.org/sp")

    def test_idp_initiated_rejected(self):
        """IdP-initiated login has no target SP on a federation provider"""
        with self.assertRaises(CannotHandleAssertion):
            AuthNRequestParser(self._federation()).idp_initiated()


class TestSAMLFederationRuntime(APITestCase):
    """What a federation provider sends to its nested SPs"""

    def setUp(self) -> None:
        self.user = create_test_admin_user()
        self.flow = create_test_flow(FlowDesignation.AUTHORIZATION)
        self.provider = SAMLProvider.objects.create(
            name=generate_id(), authorization_flow=self.flow, acs_url=""
        )
        self.sp = SAMLSP.objects.create(
            parent=self.provider,
            name="SP",
            entity_id="https://sp.fed.example.org/sp",
            enabled=True,
            acs_url="https://sp.fed.example.org/acs",
            sls_url="https://sp.fed.example.org/sls",
            sls_binding="redirect",
        )

    def _saml_session(self, provider: SAMLProvider) -> SAMLSession:
        auth_session = AuthenticatedSession.objects.create(
            session=Session.objects.create(session_key=generate_id(), last_ip="127.0.0.1"),
            user=self.user,
        )
        return SAMLSession.objects.create(
            provider=provider,
            user=self.user,
            session=auth_session,
            session_index=generate_id(),
            name_id=self.user.email,
            expires=timezone.now() + timedelta(hours=1),
        )

    def test_audience_is_nested_sp(self):
        """An assertion for a nested SP is restricted to that SP"""
        request = AuthNRequest(cfg=build_sp_config(self.provider, self.sp))
        http_request = RequestFactory().get("/")
        SessionMiddleware(dummy_get_response).process_request(http_request)
        http_request.user = self.user
        processor = AssertionProcessor(self.provider, http_request, request)
        audiences = processor.get_assertion_conditions().findall(
            f".//{{{NS_SAML_ASSERTION}}}Audience"
        )
        self.assertEqual([a.text for a in audiences], [self.sp.entity_id])

    def test_logout_goes_to_nested_sp(self):
        """The logout of a session issued to a nested SP goes to that SP's SLS"""
        saml_session = self._saml_session(self.provider)
        self.assertIsNone(session_logout_target(saml_session))
        self.assertFalse(
            SAMLSession.objects.filter(pk=saml_session.pk)
            .filter(q_session_has_logout_target())
            .exists()
        )
        SAMLSessionServiceProvider.objects.create(saml_session=saml_session, sp=self.sp)
        saml_session = SAMLSession.objects.get(pk=saml_session.pk)
        target = session_logout_target(saml_session)
        self.assertEqual(target.sls_url, "https://sp.fed.example.org/sls")
        self.assertEqual(target.sls_binding, "redirect")
        self.assertTrue(
            SAMLSession.objects.filter(pk=saml_session.pk)
            .filter(q_session_has_logout_target())
            .exists()
        )

    def test_logout_single_provider(self):
        """A provider without nested SPs keeps its own SLS"""
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=self.flow,
            acs_url="https://sp.example.org/acs",
            sls_url="https://sp.example.org/sls",
        )
        target = session_logout_target(self._saml_session(provider))
        self.assertEqual(target.sls_url, "https://sp.example.org/sls")
