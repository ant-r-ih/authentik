"""Federation sources: a source without an SSO URL that uses its nested IdPs"""

from base64 import b64encode
from unittest.mock import patch

from django.test import RequestFactory
from django.urls import reverse
from rest_framework.test import APITestCase

from authentik.core.tests.utils import create_test_admin_user, create_test_flow
from authentik.lib.generators import generate_id
from authentik.providers.saml.models import SAMLIDP
from authentik.sources.saml.api.source import SAMLSourceViewSet
from authentik.sources.saml.exceptions import UnknownIdentityProvider
from authentik.sources.saml.models import SAMLSource
from authentik.sources.saml.processors.response import ResponseProcessor

AGGREGATE = """<?xml version="1.0" encoding="UTF-8"?>
<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
  <md:EntityDescriptor entityID="https://idp1.fed.example.org/idp">
    <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
        Location="https://idp1.fed.example.org/sso"/>
    </md:IDPSSODescriptor>
  </md:EntityDescriptor>
  <md:EntityDescriptor entityID="https://idp2.fed.example.org/idp">
    <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
      <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        Location="https://idp2.fed.example.org/sso"/>
    </md:IDPSSODescriptor>
  </md:EntityDescriptor>
</md:EntitiesDescriptor>"""


def saml_response(issuer: str) -> str:
    """A minimal, unsigned SAML Response from `issuer`, base64 encoded"""
    xml = (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp" Version="2.0">'
        f"<saml:Issuer>{issuer}</saml:Issuer></samlp:Response>"
    )
    return b64encode(xml.encode()).decode()


class TestSAMLFederationSource(APITestCase):
    """Federation sources"""

    def setUp(self) -> None:
        self.user = create_test_admin_user()
        self.client.force_login(self.user)
        self.flow = create_test_flow()

    def _federation(self) -> SAMLSource:
        source = SAMLSource.objects.create(
            name=generate_id(),
            slug=generate_id(),
            pre_authentication_flow=self.flow,
            sso_url="",
        )
        SAMLIDP.objects.create(
            parent=source,
            name="IdP",
            entity_id="https://idp.fed.example.org/idp",
            enabled=True,
            sso_url="https://idp.fed.example.org/sso",
            binding_type="redirect",
        )
        return source

    def test_is_federation(self):
        """Only a source without an SSO URL and with nested IdPs is a federation"""
        self.assertTrue(self._federation().is_federation)
        single = SAMLSource.objects.create(
            name=generate_id(),
            slug=generate_id(),
            pre_authentication_flow=self.flow,
            sso_url="https://idp.example.org/sso",
        )
        self.assertFalse(single.is_federation)

    def test_create_federation(self):
        """Creating a federation source imports every IdP of the aggregate"""
        slug = generate_id()
        with patch.object(SAMLSourceViewSet, "_read_file_ref", return_value=AGGREGATE):
            response = self.client.post(
                reverse("authentik_api:samlsource-create-federation"),
                data={
                    "name": generate_id(),
                    "slug": slug,
                    "pre_authentication_flow": str(self.flow.pk),
                    "file_ref": "aggregate.xml",
                },
                format="json",
            )
        self.assertEqual(response.status_code, 201, response.content)
        self.assertTrue(response.json()["is_federation"])
        source = SAMLSource.objects.get(slug=slug)
        self.assertEqual(source.sso_url, "")
        self.assertEqual(
            set(source.identity_providers.values_list("entity_id", flat=True)),
            {"https://idp1.fed.example.org/idp", "https://idp2.fed.example.org/idp"},
        )

    def test_federation_rejects_own_sso_url(self):
        """A federation source cannot get an SSO URL of its own"""
        source = self._federation()
        url = reverse("authentik_api:samlsource-detail", kwargs={"slug": source.slug})
        response = self.client.patch(
            url, data={"sso_url": "https://hub.example.org/sso"}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        response = self.client.patch(url, data={"name": "renamed"}, format="json")
        self.assertEqual(response.status_code, 200, response.content)

    def test_last_idp_not_deleted(self):
        """The last IdP of a federation source cannot be deleted"""
        source = self._federation()
        idp = source.identity_providers.get()
        response = self.client.delete(
            reverse(
                "authentik_api:samlsource-identity-provider",
                kwargs={"slug": source.slug, "idp_id": idp.pk},
            )
        )
        self.assertEqual(response.status_code, 400)
        self.assertTrue(source.identity_providers.filter(pk=idp.pk).exists())

    def test_unknown_issuer_rejected(self):
        """A federation source rejects responses from IdPs it does not know"""
        source = self._federation()
        request = RequestFactory().post(
            "/", data={"SAMLResponse": saml_response("https://unknown.example.org")}
        )
        with self.assertRaises(UnknownIdentityProvider):
            ResponseProcessor(source, request).parse()

    def test_login_without_idp_goes_to_discovery(self):
        """Starting a login without a chosen IdP shows the discovery page"""
        source = self._federation()
        response = self.client.get(
            reverse("authentik_sources_saml:login", kwargs={"source_slug": source.slug})
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.url,
            reverse("authentik_sources_saml:ds", kwargs={"source_slug": source.slug}),
        )

    def test_login_with_unknown_idp(self):
        """Starting a login with an unknown IdP is refused"""
        source = self._federation()
        response = self.client.get(
            reverse("authentik_sources_saml:login", kwargs={"source_slug": source.slug}),
            data={"entityID": "https://unknown.example.org"},
        )
        self.assertEqual(response.status_code, 400)

    def test_slo_without_url_stays_local(self):
        """Logging out of a source without an SLO URL ends on authentik"""
        source = self._federation()
        response = self.client.get(
            reverse("authentik_sources_saml:slo", kwargs={"source_slug": source.slug})
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse("authentik_core:root-redirect"))
