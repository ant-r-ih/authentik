"""SAML Provider API Tests"""

from json import loads
from tempfile import TemporaryFile
from unittest.mock import patch

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from lxml import etree  # nosec
from rest_framework.test import APITestCase

from authentik.blueprints.tests import apply_blueprint
from authentik.common.saml.constants import NS_MAP
from authentik.core.models import Application
from authentik.core.tests.utils import create_test_admin_user, create_test_cert, create_test_flow
from authentik.crypto.builder import PrivateKeyAlg
from authentik.flows.models import FlowDesignation
from authentik.lib.generators import generate_id
from authentik.lib.tests.utils import load_fixture
from authentik.lib.xml import lxml_from_string
from authentik.providers.saml.models import SAMLSP, SAMLPropertyMapping, SAMLProvider
from authentik.sources.saml.models import SAMLNameIDPolicy
lazy from authentik.providers.saml.api.providers import _METADATA_CACHE

SIGNING_KEY_DESCRIPTORS = "//md:SPSSODescriptor/md:KeyDescriptor[@use='signing']"


def cert_body(certificate: str) -> str:
    """A certificate's base64 body, without PEM armour or whitespace"""
    return "".join(part for part in certificate.split() if "-----" not in part)


def signing_cert_bodies(metadata: str) -> list[str]:
    """The SP signing certificates listed in `metadata`, in order"""
    return [
        cert_body(text)
        for text in lxml_from_string(metadata.encode()).xpath(
            f"{SIGNING_KEY_DESCRIPTORS}//ds:X509Certificate/text()", namespaces=NS_MAP
        )
    ]


def without_first_signing_cert(metadata: str) -> str:
    """`metadata` after the SP finished its rollover and dropped its first signing certificate"""
    root = lxml_from_string(metadata.encode())
    old = root.xpath(SIGNING_KEY_DESCRIPTORS, namespaces=NS_MAP)[0]
    old.getparent().remove(old)
    return etree.tostring(root).decode()


class TestSAMLProviderAPI(APITestCase):
    """SAML Provider API Tests"""

    def setUp(self) -> None:
        super().setUp()
        self.user = create_test_admin_user()
        self.client.force_login(self.user)

    def test_detail(self):
        """Test detail"""
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
        )
        response = self.client.get(
            reverse("authentik_api:samlprovider-detail", kwargs={"pk": provider.pk}),
        )
        self.assertEqual(200, response.status_code)
        Application.objects.create(name=generate_id(), provider=provider, slug=generate_id())
        response = self.client.get(
            reverse("authentik_api:samlprovider-detail", kwargs={"pk": provider.pk}),
        )
        self.assertEqual(200, response.status_code)

    def test_create_validate_signing_kp(self):
        """Test create"""
        cert = create_test_cert()
        response = self.client.post(
            reverse("authentik_api:samlprovider-list"),
            data={
                "name": generate_id(),
                "authorization_flow": create_test_flow().pk,
                "invalidation_flow": create_test_flow().pk,
                "acs_url": "http://localhost",
                "signing_kp": cert.pk,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertJSONEqual(
            response.content,
            {
                "non_field_errors": [
                    (
                        "With a signing keypair selected, at least one "
                        "of 'Sign assertion' and 'Sign Response' must be selected."
                    )
                ]
            },
        )
        response = self.client.post(
            reverse("authentik_api:samlprovider-list"),
            data={
                "name": generate_id(),
                "authorization_flow": create_test_flow().pk,
                "invalidation_flow": create_test_flow().pk,
                "acs_url": "http://localhost",
                "signing_kp": cert.pk,
                "sign_assertion": True,
            },
        )
        self.assertEqual(response.status_code, 201)

    def test_create_validate_unsupported_key_type(self):
        """Test validation rejects unsupported key types (Ed25519)"""

        # Create an Ed25519 certificate
        ed25519_cert = create_test_cert(PrivateKeyAlg.ED25519)

        response = self.client.post(
            reverse("authentik_api:samlprovider-list"),
            data={
                "name": generate_id(),
                "authorization_flow": create_test_flow().pk,
                "invalidation_flow": create_test_flow().pk,
                "acs_url": "http://localhost",
                "signing_kp": ed25519_cert.pk,
                "sign_assertion": True,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("signing_kp", loads(response.content))
        self.assertJSONEqual(
            response.content,
            {
                "signing_kp": [
                    "Key type Ed25519 is not supported. "
                    "Supported key types are: RSA, Elliptic Curve, DSA."
                ]
            },
        )

    def test_create_validate_unsupported_key_type_verification_encryption(self):
        """Test validation rejects unsupported key types on the verification and encryption
        keypairs"""
        ed25519_cert = create_test_cert(PrivateKeyAlg.ED25519)

        response = self.client.post(
            reverse("authentik_api:samlprovider-list"),
            data={
                "name": generate_id(),
                "authorization_flow": create_test_flow().pk,
                "invalidation_flow": create_test_flow().pk,
                "acs_url": "http://localhost",
                "verification_kp": ed25519_cert.pk,
                "encryption_kp": ed25519_cert.pk,
            },
        )
        self.assertEqual(response.status_code, 400)
        message = (
            "Key type Ed25519 is not supported. Supported key types are: RSA, Elliptic Curve, DSA."
        )
        self.assertJSONEqual(
            response.content,
            {"verification_kp": [message], "encryption_kp": [message]},
        )

    def test_metadata(self):
        """Test metadata export (normal)"""
        self.client.logout()
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
        )
        Application.objects.create(name=generate_id(), provider=provider, slug=generate_id())
        response = self.client.get(
            reverse("authentik_api:samlprovider-metadata", kwargs={"pk": provider.pk}),
        )
        self.assertEqual(200, response.status_code)

    def test_metadata_download(self):
        """Test metadata export (download)"""
        self.client.logout()
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
        )
        Application.objects.create(name=generate_id(), provider=provider, slug=generate_id())
        response = self.client.get(
            reverse("authentik_api:samlprovider-metadata", kwargs={"pk": provider.pk})
            + "?download",
        )
        self.assertEqual(200, response.status_code)
        self.assertIn("Content-Disposition", response)
        # Test download with Accept: application/xml
        response = self.client.get(
            reverse("authentik_api:samlprovider-metadata", kwargs={"pk": provider.pk})
            + "?download",
            HTTP_ACCEPT="application/xml",
        )
        self.assertEqual(200, response.status_code)
        self.assertIn("Content-Disposition", response)

        response = self.client.get(
            reverse("authentik_api:samlprovider-metadata", kwargs={"pk": provider.pk})
            + "?download",
            HTTP_ACCEPT="application/xml;charset=UTF-8",
        )
        self.assertEqual(200, response.status_code)
        self.assertIn("Content-Disposition", response)

    def test_metadata_invalid(self):
        """Test metadata export (invalid)"""
        self.client.logout()
        # Provider without application
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
        )
        response = self.client.get(
            reverse("authentik_api:samlprovider-metadata", kwargs={"pk": provider.pk}),
        )
        self.assertEqual(404, response.status_code)
        response = self.client.get(
            reverse("authentik_api:samlprovider-metadata", kwargs={"pk": "abc"}),
        )
        self.assertEqual(404, response.status_code)
        response = self.client.get(
            reverse("authentik_api:samlprovider-metadata", kwargs={"pk": provider.pk}),
            HTTP_ACCEPT="application/invalid-mime-type",
        )
        self.assertEqual(406, response.status_code)

    def test_metadata_cached_and_etag(self):
        """Test signed SAML metadata is cached and serves 304 on matching If-None-Match"""
        self.client.logout()
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
            signing_kp=create_test_cert(),
            verification_kp=create_test_cert(),
        )
        Application.objects.create(name=generate_id(), provider=provider, slug=generate_id())
        url = reverse("authentik_api:samlprovider-metadata", kwargs={"pk": provider.pk})

        def metadata_db_queries(captured) -> list[str]:
            tables = (
                "authentik_providers_saml_samlprovider",
                "authentik_core_application",
                "authentik_crypto_certificatekeypair",
            )
            return [q["sql"] for q in captured if any(t in q["sql"] for t in tables)]

        # Warm brand/middleware caches, then clear metadata cache to measure a true cold miss
        self.client.get(url)
        _METADATA_CACHE.clear()

        with CaptureQueriesContext(connection) as cold_ctx:
            res_json = self.client.get(url)
        self.assertEqual(res_json.status_code, 200)
        self.assertEqual(len(metadata_db_queries(cold_ctx)), 1)
        etag_json = res_json["ETag"]
        self.assertEqual(res_json["Cache-Control"], "private, no-cache")

        # Warm JSON and ?download XML both reuse cached signed metadata
        with patch(
            "authentik.providers.saml.processors.metadata.sign_xml_element",
            side_effect=AssertionError,
        ):
            res_json_cached = self.client.get(url)
            self.assertEqual(res_json_cached.status_code, 200)
            self.assertEqual(res_json_cached.json()["metadata"], res_json.json()["metadata"])
            self.assertEqual(res_json_cached["ETag"], etag_json)

            res_xml = self.client.get(url + "?download")
            self.assertEqual(res_xml.status_code, 200)
            self.assertEqual(res_xml.content.decode(), res_json.json()["metadata"])
            etag_xml = res_xml["ETag"]
            self.assertNotEqual(etag_xml, etag_json)

            # Matching If-None-Match returns 304 without touching cache or signing
            with patch(
                "authentik.providers.saml.api.providers._get_cached_metadata",
                side_effect=AssertionError,
            ):
                res_304 = self.client.get(url + "?download", HTTP_IF_NONE_MATCH=etag_xml)
                self.assertEqual(res_304.status_code, 304)
                self.assertEqual(res_304["ETag"], etag_xml)
                self.assertEqual(res_304["Cache-Control"], "private, no-cache")

                res_304_weak = self.client.get(url, HTTP_IF_NONE_MATCH=f"W/{etag_json}")
                self.assertEqual(res_304_weak.status_code, 304)

    def test_metadata_cache_invalidation(self):
        """Test metadata ETag and cache invalidate on provider, app, cert, and binding changes"""
        self.client.logout()
        cert = create_test_cert()
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
            signing_kp=cert,
        )
        app = Application.objects.create(name=generate_id(), provider=provider, slug=generate_id())
        url = reverse("authentik_api:samlprovider-metadata", kwargs={"pk": provider.pk})

        res_initial = self.client.get(url + "?download")
        self.assertEqual(res_initial.status_code, 200)
        etag = res_initial["ETag"]

        provider.issuer_override = "https://idp.example.test/saml"
        provider.save()
        res_updated = self.client.get(url + "?download", HTTP_IF_NONE_MATCH=etag)
        self.assertEqual(res_updated.status_code, 200)
        self.assertNotEqual(res_updated["ETag"], etag)
        self.assertIn("https://idp.example.test/saml", res_updated.content.decode())

        new_slug = generate_id()
        app.slug = new_slug
        app.save()
        res_slug = self.client.get(url + "?download", HTTP_IF_NONE_MATCH=res_updated["ETag"])
        self.assertEqual(res_slug.status_code, 200)
        self.assertNotEqual(res_slug["ETag"], res_updated["ETag"])
        self.assertIn(new_slug, res_slug.content.decode())

        new_cert = create_test_cert()
        cert.certificate_data = new_cert.certificate_data
        cert.key_data = new_cert.key_data
        cert.save()
        res_rotated = self.client.get(url + "?download", HTTP_IF_NONE_MATCH=res_slug["ETag"])
        self.assertEqual(res_rotated.status_code, 200)
        self.assertNotEqual(res_rotated["ETag"], res_slug["ETag"])

        # A different version or build may render different XML, so it must not reuse the ETag
        for name in ("authentik_version", "authentik_build_hash"):
            with patch(
                f"authentik.providers.saml.api.providers.{name}",
                return_value=generate_id(),
            ):
                res_upgraded = self.client.get(
                    url + "?download", HTTP_IF_NONE_MATCH=res_rotated["ETag"]
                )
            self.assertEqual(res_upgraded.status_code, 200)
            self.assertNotEqual(res_upgraded["ETag"], res_rotated["ETag"])

        # Arbitrary unknown force_binding values share one bounded cache key
        res_bad_a = self.client.get(url + "?force_binding=unknown-a")
        self.assertEqual(res_bad_a.status_code, 200)
        with patch(
            "authentik.providers.saml.processors.metadata.sign_xml_element",
            side_effect=AssertionError,
        ):
            res_bad_b = self.client.get(url + "?force_binding=unknown-b")
            self.assertEqual(res_bad_b.status_code, 200)
            self.assertEqual(res_bad_b["ETag"], res_bad_a["ETag"])

    def test_metadata_preconditions(self):
        """Test metadata ignores If-Unmodified-Since and checks If-Match against the ETag"""
        self.client.logout()
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
            signing_kp=create_test_cert(),
        )
        Application.objects.create(name=generate_id(), provider=provider, slug=generate_id())
        url = reverse("authentik_api:samlprovider-metadata", kwargs={"pk": provider.pk})

        res = self.client.get(url, HTTP_IF_UNMODIFIED_SINCE="Wed, 21 Oct 2015 07:28:00 GMT")
        self.assertEqual(res.status_code, 200)
        etag = res["ETag"]

        self.assertEqual(self.client.get(url, HTTP_IF_MATCH=etag).status_code, 200)
        self.assertEqual(self.client.get(url, HTTP_IF_MATCH="*").status_code, 200)
        self.assertEqual(self.client.get(url, HTTP_IF_MATCH='"other"').status_code, 412)
        # If-Match uses strong comparison, so a weak tag never matches
        self.assertEqual(self.client.get(url, HTTP_IF_MATCH=f"W/{etag}").status_code, 412)
        self.assertEqual(self.client.get(url, HTTP_IF_NONE_MATCH="*").status_code, 304)
        # A failed If-Match wins over If-None-Match (RFC 9110 13.2.2)
        res_both = self.client.get(url, HTTP_IF_MATCH='"other"', HTTP_IF_NONE_MATCH="*")
        self.assertEqual(res_both.status_code, 412)

    def test_import_success(self):
        """Test metadata import (success case)"""
        name = generate_id()
        authorization_flow = create_test_flow(FlowDesignation.AUTHORIZATION)
        invalidation_flow = create_test_flow(FlowDesignation.INVALIDATION)
        with TemporaryFile() as metadata:
            metadata.write(load_fixture("fixtures/simple.xml").encode())
            metadata.seek(0)
            response = self.client.post(
                reverse("authentik_api:samlprovider-import-metadata"),
                {
                    "file": metadata,
                    "name": name,
                    "authorization_flow": authorization_flow.pk,
                    "invalidation_flow": invalidation_flow.pk,
                },
                format="multipart",
            )
        self.assertEqual(201, response.status_code)
        body = response.json()
        self.assertIn("pk", body)
        self.assertEqual(body["name"], name)
        self.assertEqual(body["authorization_flow"], str(authorization_flow.pk))
        self.assertEqual(body["invalidation_flow"], str(invalidation_flow.pk))

    def test_import_existing_provider_refreshes_metadata(self):
        """Test refreshing an existing provider from newer metadata."""
        authorization_flow = create_test_flow(FlowDesignation.AUTHORIZATION)
        invalidation_flow = create_test_flow(FlowDesignation.INVALIDATION)
        with TemporaryFile() as metadata:
            metadata.write(load_fixture("fixtures/simple.xml").encode())
            metadata.seek(0)
            response = self.client.post(
                reverse("authentik_api:samlprovider-import-metadata"),
                {
                    "file": metadata,
                    "name": "Initial provider",
                    "authorization_flow": authorization_flow.pk,
                    "invalidation_flow": invalidation_flow.pk,
                },
                format="multipart",
            )
        self.assertEqual(response.status_code, 201)
        provider = SAMLProvider.objects.get(pk=response.json()["pk"])

        with TemporaryFile() as metadata:
            metadata.write(load_fixture("fixtures/multi-bindings.xml").encode())
            metadata.seek(0)
            response = self.client.post(
                reverse("authentik_api:samlprovider-import-metadata"),
                {
                    "file": metadata,
                    "provider": provider.pk,
                    "name": "Refreshed provider",
                },
                format="multipart",
            )

        self.assertEqual(response.status_code, 200)
        provider.refresh_from_db()
        self.assertEqual(response.json()["pk"], provider.pk)
        self.assertEqual(provider.name, "Refreshed provider")
        self.assertEqual(
            provider.acs_url,
            "https://sp-b.example.org:10446/Shibboleth.sso/SAML2/POST",
        )
        self.assertEqual(provider.audience, "https://sp-b.example.org/shibboleth")
        # The SP does not sign its AuthnRequests, so no verification certificate is set
        self.assertIsNone(provider.verification_kp_ring)
        self.assertIsNotNone(provider.encryption_kp_ring)
        self.assertEqual(provider.encryption_kp_ring.bindings.count(), 1)

    def test_import_failed(self):
        """Test metadata import (invalid xml)"""
        with TemporaryFile() as metadata:
            metadata.write(b"invalid")
            metadata.seek(0)
            response = self.client.post(
                reverse("authentik_api:samlprovider-import-metadata"),
                {
                    "file": metadata,
                    "name": generate_id(),
                    "authorization_flow": create_test_flow().pk,
                },
                format="multipart",
            )
        self.assertEqual(400, response.status_code)

    def test_import_doctype(self):
        """Test metadata import (document type declaration)"""
        authorization_flow = create_test_flow(FlowDesignation.AUTHORIZATION)
        invalidation_flow = create_test_flow(FlowDesignation.INVALIDATION)
        metadata_xml = load_fixture("fixtures/simple.xml").replace(
            '<?xml version="1.0"?>',
            '<?xml version="1.0"?><!DOCTYPE md:EntityDescriptor>',
        )
        with TemporaryFile() as metadata:
            metadata.write(metadata_xml.encode())
            metadata.seek(0)
            response = self.client.post(
                reverse("authentik_api:samlprovider-import-metadata"),
                {
                    "file": metadata,
                    "name": generate_id(),
                    "authorization_flow": authorization_flow.pk,
                    "invalidation_flow": invalidation_flow.pk,
                },
                format="multipart",
            )
        self.assertEqual(400, response.status_code)
        self.assertEqual(
            response.json(),
            ["Failed to import Metadata: XML document contains a DOCTYPE declaration"],
        )

    def test_import_invalid(self):
        """Test metadata import (invalid input)"""
        response = self.client.post(
            reverse("authentik_api:samlprovider-import-metadata"),
            {
                "name": generate_id(),
            },
            format="multipart",
        )
        self.assertEqual(400, response.status_code)

    @apply_blueprint("system/providers-saml.yaml")
    def test_preview(self):
        """Test Preview API Endpoint"""
        provider: SAMLProvider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
        )
        provider.property_mappings.set(SAMLPropertyMapping.objects.all())
        Application.objects.create(name=generate_id(), provider=provider, slug=generate_id())
        response = self.client.get(
            reverse("authentik_api:samlprovider-preview-user", kwargs={"pk": provider.pk})
        )
        self.assertEqual(response.status_code, 200)
        body = loads(response.content.decode())["preview"]["attributes"]
        self.assertEqual(
            [x for x in body if x["Name"] == "http://schemas.goauthentik.io/2021/02/saml/username"][
                0
            ]["Value"],
            [self.user.username],
        )

    def test_service_providers_preview_entities(self):
        """Test preview endpoint for service providers with DTO payload."""
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
        )
        existing = SAMLSP.objects.create(
            parent=provider,
            name=generate_id(),
            entity_id="https://sp-existing.example.org/metadata",
            enabled=True,
            acs_url="https://sp-existing.example.org/acs",
            sp_binding="post",
            sls_url="",
            sls_binding="post",
        )
        response = self.client.post(
            reverse(
                "authentik_api:samlprovider-service-providers-preview",
                kwargs={"pk": provider.pk},
            ),
            data={
                "input_mode": "entities",
                "entities": [
                    {
                        "entity_id": existing.entity_id,
                        "display_name": "Existing SP Display",
                        "acs_binding": "post",
                        "acs_location": existing.acs_url,
                        "auth_n_request_signed": False,
                        "assertion_signed": False,
                        "name_id_policy": SAMLNameIDPolicy.UNSPECIFIED,
                    }
                ],
            },
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        self.assertEqual(response.json()["results"][0]["compare"]["entity_id"], existing.entity_id)
        self.assertEqual(
            response.json()["results"][0]["metadata"]["display_name"],
            "Existing SP Display",
        )

    def test_service_providers_apply_entities(self):
        """Test apply endpoint for service providers with DTO payload."""
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
        )
        response = self.client.post(
            reverse(
                "authentik_api:samlprovider-service-providers-apply",
                kwargs={"pk": provider.pk},
            ),
            data={
                "input_mode": "entities",
                "entities": [
                    {
                        "entity_id": "https://sp-new.example.org/metadata",
                        "display_name": "New SP Display",
                        "acs_binding": "post",
                        "acs_location": "https://sp-new.example.org/acs",
                        "auth_n_request_signed": False,
                        "assertion_signed": False,
                        "name_id_policy": SAMLNameIDPolicy.UNSPECIFIED,
                    }
                ],
            },
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["summary"]["created"], 1)
        created = provider.service_providers.get(entity_id="https://sp-new.example.org/metadata")
        self.assertEqual(created.name, "New SP Display")
        self.assertEqual(created.acs_url, "https://sp-new.example.org/acs")

    def test_service_provider_nested_crud(self):
        """Test nested list/detail/patch/delete endpoints for SAMLSP."""
        provider = SAMLProvider.objects.create(
            name=generate_id(),
            authorization_flow=create_test_flow(),
        )
        sp = SAMLSP.objects.create(
            parent=provider,
            name="before",
            entity_id="https://sp-crud.example.org/metadata",
            enabled=True,
            acs_url="https://sp-crud.example.org/acs",
            sp_binding="post",
            sls_url="",
            sls_binding="post",
        )
        list_response = self.client.get(
            reverse("authentik_api:samlprovider-service-providers", kwargs={"pk": provider.pk}),
        )
        self.assertEqual(list_response.status_code, 200)
        self.assertEqual(len(list_response.json()["results"]), 1)

        detail_url = reverse(
            "authentik_api:samlprovider-service-provider",
            kwargs={"pk": provider.pk, "sp_id": sp.pk},
        )
        detail_response = self.client.get(detail_url)
        self.assertEqual(detail_response.status_code, 200)
        self.assertEqual(detail_response.json()["entity_id"], sp.entity_id)

        patch_response = self.client.patch(detail_url, data={"name": "after"}, format="json")
        self.assertEqual(patch_response.status_code, 200)
        self.assertEqual(patch_response.json()["name"], "after")

        other = SAMLSP.objects.create(
            parent=provider,
            name="other",
            entity_id="https://sp-crud-other.example.org/metadata",
            acs_url="https://sp-crud-other.example.org/acs",
        )
        delete_response = self.client.delete(detail_url)
        self.assertEqual(delete_response.status_code, 204)
        self.assertFalse(provider.service_providers.filter(pk=sp.pk).exists())

        # The last service provider of a federation provider cannot be deleted
        last_url = reverse(
            "authentik_api:samlprovider-service-provider",
            kwargs={"pk": provider.pk, "sp_id": other.pk},
        )
        self.assertEqual(self.client.delete(last_url).status_code, 400)
        self.assertTrue(provider.service_providers.filter(pk=other.pk).exists())
