"""Federation models for SAML entities imported from metadata aggregates."""

from __future__ import annotations

from uuid import uuid4

from django.db import models
from django.utils.translation import gettext_lazy as _

from authentik.common.saml.constants import (
    DSA_SHA1,
    ECDSA_SHA1,
    ECDSA_SHA256,
    ECDSA_SHA384,
    ECDSA_SHA512,
    RSA_SHA1,
    RSA_SHA256,
    RSA_SHA384,
    RSA_SHA512,
    SHA1,
    SHA256,
    SHA384,
    SHA512,
)
from authentik.crypto.models import CertificateKeyPair
from authentik.lib.models import (
    DomainlessURLValidator,
    InternallyManagedMixin,
    SimpleThroughModel,
)
from authentik.sources.saml.models import SAMLBindingTypes, SAMLNameIDPolicy

# Keep SP binding tokens local to avoid importing SAMLBindings from models.py.
SP_BINDING_REDIRECT = "redirect"
SP_BINDING_POST = "post"
SP_BINDING_CHOICES = (
    (SP_BINDING_REDIRECT, _("Redirect")),
    (SP_BINDING_POST, _("Post")),
)


class SAMLMetadataEntityBase(models.Model):
    """Common fields for metadata-managed SAML entities."""

    uuid = models.UUIDField(default=uuid4, editable=False, unique=True)

    name = models.TextField(blank=True, default="")
    entity_id = models.TextField(help_text=_("SAML EntityID (Issuer)"))
    enabled = models.BooleanField(default=False)

    created = models.DateTimeField(auto_now_add=True)
    last_updated = models.DateTimeField(auto_now=True)

    verification_kp = models.ForeignKey(
        CertificateKeyPair,
        default=None,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        verbose_name=_("Verification Certificate"),
    )
    signing_kp = models.ForeignKey(
        CertificateKeyPair,
        default=None,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        verbose_name=_("Signing Keypair"),
    )
    encryption_kp = models.ForeignKey(
        CertificateKeyPair,
        default=None,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
        verbose_name=_("Encryption Keypair"),
    )

    verification_kp_ring = models.OneToOneField(
        "authentik_crypto.CertificateKeyPairRing",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    signing_kp_ring = models.OneToOneField(
        "authentik_crypto.CertificateKeyPairRing",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    encryption_kp_ring = models.OneToOneField(
        "authentik_crypto.CertificateKeyPairRing",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )

    verification_kp_override = models.BooleanField(
        default=False,
        help_text=_("Use local key; otherwise inherit from owner."),
    )
    signing_kp_override = models.BooleanField(
        default=False,
        help_text=_("Use local key; otherwise inherit from owner."),
    )
    encryption_kp_override = models.BooleanField(
        default=False,
        help_text=_("Use local key; otherwise inherit from owner."),
    )

    freeze_verification_kp = models.BooleanField(default=False)
    freeze_signing_kp = models.BooleanField(default=False)
    freeze_encryption_kp = models.BooleanField(default=False)

    local_override_set = models.BooleanField(default=False)

    metadata_snapshot = models.JSONField(default=dict, blank=True)
    metadata_last_import = models.DateTimeField(default=None, null=True, blank=True)
    metadata_hash = models.CharField(max_length=64, default="", blank=True)

    class Meta:
        abstract = True


class SAMLSP(SAMLMetadataEntityBase):
    """Metadata-managed SP entity attached to a SAMLProvider."""

    parent = models.ForeignKey(
        "authentik_providers_saml.SAMLProvider",
        on_delete=models.CASCADE,
        related_name="service_providers",
    )

    acs_url = models.TextField(validators=[DomainlessURLValidator(schemes=("http", "https"))])
    sp_binding = models.TextField(choices=SP_BINDING_CHOICES, default=SP_BINDING_POST)

    sls_url = models.TextField(blank=True, default="")
    sls_binding = models.TextField(choices=SP_BINDING_CHOICES, default=SP_BINDING_POST)

    authn_requests_signed = models.BooleanField(default=False)
    want_assertions_signed = models.BooleanField(default=False)

    name_id_policy = models.TextField(
        choices=SAMLNameIDPolicy.choices,
        default=SAMLNameIDPolicy.UNSPECIFIED,
    )

    property_mappings_override = models.BooleanField(
        default=False,
        help_text=_(
            "If enabled, use this SAMLSP's property mappings instead of provider mappings."
        ),
    )
    property_mappings = models.ManyToManyField(
        "authentik_providers_saml.SAMLPropertyMapping",
        blank=True,
        related_name="samlsp_overrides",
        through="SAMLSPPropertyMapping",
        help_text=_("Per-SP property mappings."),
    )

    class Meta:
        verbose_name = _("SAML Service Provider")
        verbose_name_plural = _("SAML Service Providers")
        unique_together = [("parent", "entity_id")]
        indexes = [
            models.Index(fields=["parent", "entity_id"]),
            models.Index(fields=["parent", "enabled"]),
        ]

    def __str__(self) -> str:
        """Return display name."""
        return f"SAML SP {self.name or self.entity_id}"


class SAMLSPPropertyMapping(SimpleThroughModel):
    """Explicit through model for SAMLSP.property_mappings."""

    samlsp = models.ForeignKey("authentik_providers_saml.SAMLSP", on_delete=models.CASCADE)
    samlpropertymapping = models.ForeignKey(
        "authentik_providers_saml.SAMLPropertyMapping", on_delete=models.CASCADE
    )

    class Meta:
        unique_together = (("samlsp", "samlpropertymapping"),)
        verbose_name = _("SAML SP Property Mapping")
        verbose_name_plural = _("SAML SP Property Mappings")

    def __str__(self) -> str:
        return (
            f"SAMLSPPropertyMapping for SP {self.samlsp_id} "
            f"and PropertyMapping {self.samlpropertymapping_id}."
        )


class SAMLIDP(SAMLMetadataEntityBase):
    """Metadata-managed IdP entity attached to a SAMLSource."""

    parent = models.ForeignKey(
        "authentik_sources_saml.SAMLSource",
        on_delete=models.CASCADE,
        related_name="identity_providers",
    )

    sso_url = models.TextField(
        validators=[DomainlessURLValidator(schemes=("http", "https"))],
        verbose_name=_("SSO URL"),
        help_text=_("URL that the initial Login request is sent to."),
    )
    slo_url = models.TextField(
        validators=[DomainlessURLValidator(schemes=("http", "https"))],
        default=None,
        blank=True,
        null=True,
        verbose_name=_("SLO URL"),
        help_text=_("Optional URL if your IDP supports Single-Logout."),
    )

    allow_idp_initiated = models.BooleanField(default=False)
    name_id_policy = models.TextField(
        choices=SAMLNameIDPolicy.choices,
        default=SAMLNameIDPolicy.PERSISTENT,
    )
    binding_type = models.CharField(
        max_length=100,
        choices=SAMLBindingTypes.choices,
        default=SAMLBindingTypes.REDIRECT,
    )

    digest_algorithm = models.TextField(
        choices=(
            (SHA1, _("SHA1")),
            (SHA256, _("SHA256")),
            (SHA384, _("SHA384")),
            (SHA512, _("SHA512")),
        ),
        default=SHA256,
    )
    signature_algorithm = models.TextField(
        choices=(
            (RSA_SHA1, _("RSA-SHA1")),
            (RSA_SHA256, _("RSA-SHA256")),
            (RSA_SHA384, _("RSA-SHA384")),
            (RSA_SHA512, _("RSA-SHA512")),
            (ECDSA_SHA1, _("ECDSA-SHA1")),
            (ECDSA_SHA256, _("ECDSA-SHA256")),
            (ECDSA_SHA384, _("ECDSA-SHA384")),
            (ECDSA_SHA512, _("ECDSA-SHA512")),
            (DSA_SHA1, _("DSA-SHA1")),
        ),
        default=RSA_SHA256,
    )

    signed_assertion = models.BooleanField(default=True)
    signed_response = models.BooleanField(default=False)

    class Meta:
        verbose_name = _("SAML Identity Provider")
        verbose_name_plural = _("SAML Identity Providers")
        unique_together = [("parent", "entity_id")]
        indexes = [
            models.Index(fields=["parent", "entity_id"]),
            models.Index(fields=["parent", "enabled"]),
        ]

    def __str__(self) -> str:
        """Return display name."""
        return f"SAML IdP {self.name or self.entity_id}"


class SAMLSessionServiceProvider(models.Model, InternallyManagedMixin):
    """The nested SP a SAML session of a federation provider was issued to."""

    saml_session = models.OneToOneField(
        "authentik_providers_saml.SAMLSession",
        on_delete=models.CASCADE,
        primary_key=True,
        related_name="federated_sp",
    )
    sp = models.ForeignKey(SAMLSP, on_delete=models.CASCADE, related_name="+")

    class Meta:
        verbose_name = _("SAML Session Service Provider")
        verbose_name_plural = _("SAML Session Service Providers")

    def __str__(self) -> str:
        return f"{self.saml_session_id}:{self.sp_id}"
