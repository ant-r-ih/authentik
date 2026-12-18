"""saml sp views"""

from urllib.parse import parse_qsl, urlparse, urlunparse

from django.contrib.auth import logout
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import SuspiciousOperation
from django.http import Http404, HttpRequest, HttpResponse
from django.http.response import HttpResponseBadRequest
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils.decorators import method_decorator
from django.utils.html import escape
from django.utils.http import urlencode
from django.utils.translation import gettext as _
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from structlog.stdlib import get_logger
from xmlsec import InternalError, VerificationError

from authentik.flows.challenge import (
    PLAN_CONTEXT_ATTRS,
    PLAN_CONTEXT_TITLE,
    PLAN_CONTEXT_URL,
    AutosubmitChallenge,
    Challenge,
    ChallengeResponse,
)
from authentik.flows.exceptions import FlowNonApplicableException
from authentik.flows.models import in_memory_stage
from authentik.flows.planner import (
    PLAN_CONTEXT_REDIRECT,
    PLAN_CONTEXT_SOURCE,
    PLAN_CONTEXT_SSO,
    FlowPlan,
    FlowPlanner,
)
from authentik.flows.stage import ChallengeStageView
from authentik.flows.views.executor import NEXT_ARG_NAME, SESSION_KEY_GET, SESSION_KEY_PLAN
from authentik.lib.views import bad_request_message
from authentik.providers.saml.utils.encoding import nice64
from authentik.sources.saml.exceptions import SAMLException
from authentik.sources.saml.models import SAMLBindingTypes, SAMLSource
from authentik.sources.saml.processors.metadata import MetadataProcessor
from authentik.sources.saml.processors.request import RequestProcessor
from authentik.sources.saml.processors.response import ResponseProcessor
from authentik.stages.consent.stage import PLAN_CONTEXT_CONSENT_HEADER, ConsentStageView

LOGGER = get_logger()


class AutosubmitStageView(ChallengeStageView):
    """Wrapper stage to create an autosubmit challenge from plan context variables"""

    def get_challenge(self, *args, **kwargs) -> Challenge:
        return AutosubmitChallenge(
            data={
                "component": "ak-stage-autosubmit",
                "title": self.executor.plan.context.get(PLAN_CONTEXT_TITLE, ""),
                "url": self.executor.plan.context.get(PLAN_CONTEXT_URL, ""),
                "attrs": self.executor.plan.context.get(PLAN_CONTEXT_ATTRS, ""),
            },
        )

    # Since `ak-stage-autosubmit` redirects off site, we don't have anything to check
    def challenge_valid(self, response: ChallengeResponse) -> HttpResponse:
        return HttpResponseBadRequest()


class InitiateView(View):
    """Get the Form with SAML Request, which sends us to the IDP"""

    def handle_login_flow(self, source: SAMLSource, *stages_to_append, **kwargs) -> HttpResponse:
        """Prepare Authentication Plan, redirect user FlowExecutor"""
        # Ensure redirect is carried through when user was trying to
        # authorize application
        final_redirect = self.request.session.get(SESSION_KEY_GET, {}).get(
            NEXT_ARG_NAME, "authentik_core:if-user"
        )
        kwargs.update(
            {
                PLAN_CONTEXT_SSO: True,
                PLAN_CONTEXT_SOURCE: source,
                PLAN_CONTEXT_REDIRECT: final_redirect,
            }
        )
        # We run the Flow planner here so we can pass the Pending user in the context
        planner = FlowPlanner(source.pre_authentication_flow)
        planner.allow_empty_flows = True
        try:
            plan = planner.plan(self.request, kwargs)
        except FlowNonApplicableException:
            raise Http404 from None
        for stage in stages_to_append:
            plan.append_stage(stage)
        return plan.to_redirect(self.request, source.pre_authentication_flow)

    def get(self, request: HttpRequest, source_slug: str) -> HttpResponse:
        """Replies with an XHTML SSO Request."""
        source: SAMLSource = get_object_or_404(SAMLSource, slug=source_slug)
        if not source.enabled:
            raise Http404
        relay_state = request.GET.get("next", "")
        auth_n_req = RequestProcessor(source, request, relay_state)
        # A federation source has no SSO URL of its own: an IdP must be chosen first
        if auth_n_req.idp is None and source.is_federation:
            if auth_n_req.entity_id:
                return bad_request_message(
                    request, _("The identity provider is not registered with this source.")
                )
            params = {"next": relay_state} if relay_state else {}
            ds_url = reverse("authentik_sources_saml:ds", kwargs={"source_slug": source.slug})
            return redirect(f"{ds_url}?{urlencode(params)}" if params else ds_url)
        resolved_binding = auth_n_req.cfg.binding_type
        resolved_sso_url = auth_n_req.cfg.sso_url
        # If the source is configured for Redirect bindings, we can just redirect there
        if resolved_binding == SAMLBindingTypes.REDIRECT:
            # Parse the initial SSO URL
            sso_url = urlparse(resolved_sso_url)
            # Parse the querystring into a dict...
            url_kwargs = dict(parse_qsl(sso_url.query))
            # ... and update it with the SAML args
            url_kwargs.update(auth_n_req.build_auth_n_detached())
            # Update the url
            final_url = urlunparse(sso_url._replace(query=urlencode(url_kwargs)))
            return redirect(final_url)
        # As POST Binding we show a form
        try:
            saml_request = nice64(auth_n_req.build_auth_n())
        except InternalError as exc:
            LOGGER.warning("Failed to build SAML request", source=source.slug, exc=exc)
            return bad_request_message(request, _("Failed to build the SAML request."))
        injected_stages = []
        plan_kwargs = {
            PLAN_CONTEXT_TITLE: f"Redirecting to {source.name}...",
            PLAN_CONTEXT_ATTRS: {
                "SAMLRequest": saml_request,
                "RelayState": relay_state,
            },
            PLAN_CONTEXT_URL: resolved_sso_url,
        }
        # For just POST we add a consent stage,
        # otherwise we default to POST_AUTO, with direct redirect
        if resolved_binding == SAMLBindingTypes.POST:
            injected_stages.append(in_memory_stage(ConsentStageView))
            plan_kwargs[PLAN_CONTEXT_CONSENT_HEADER] = _("Continue to {source_name}").format(
                source_name=source.name
            )
        injected_stages.append(in_memory_stage(AutosubmitStageView))
        return self.handle_login_flow(
            source,
            *injected_stages,
            **plan_kwargs,
        )


@method_decorator(csrf_exempt, name="dispatch")
class ACSView(View):
    """AssertionConsumerService, consume assertion and log user in"""

    def error_response(self, source: SAMLSource, exc: Exception) -> HttpResponse:
        """Log the full error for administrators and show the user a generic message"""
        LOGGER.warning("Failed to process SAML response", source=source.slug, exc=exc)
        if isinstance(exc, SAMLException):
            message = exc.default_message
        else:
            message = _("Failed to process the SAML response.")
        return bad_request_message(self.request, message)

    def post(self, request: HttpRequest, source_slug: str) -> HttpResponse:
        """Handles a POSTed SSO Assertion and logs the user in."""
        source: SAMLSource = get_object_or_404(SAMLSource, slug=source_slug)
        if not source.enabled:
            raise Http404
        processor = ResponseProcessor(source, request)
        try:
            processor.parse()
        except (
            SAMLException,
            SuspiciousOperation,
            VerificationError,
            ValueError,
        ) as exc:
            return self.error_response(source, exc)

        try:
            if SESSION_KEY_PLAN in request.session:
                plan: FlowPlan = self.request.session[SESSION_KEY_PLAN]
                plan_redirect = plan.context.get(PLAN_CONTEXT_REDIRECT)
                if plan_redirect:
                    self.request.session[SESSION_KEY_GET] = {NEXT_ARG_NAME: plan_redirect}
            return processor.prepare_flow_manager().get_flow()
        except (SAMLException, ValueError) as exc:
            return self.error_response(source, exc)


class SLOView(LoginRequiredMixin, View):
    """Single-Logout-View"""

    def dispatch(self, request: HttpRequest, source_slug: str) -> HttpResponse:
        """Log user out and redirect them to the IdP's SLO URL."""
        source: SAMLSource = get_object_or_404(SAMLSource, slug=source_slug)
        if not source.enabled:
            raise Http404
        logout(request)
        # Without an SLO URL (e.g. a federation source) the logout stays local
        if not source.slo_url:
            return redirect("authentik_core:root-redirect")
        return redirect(source.slo_url)


class MetadataView(View):
    """Return XML Metadata for IDP"""

    def dispatch(self, request: HttpRequest, source_slug: str) -> HttpResponse:
        """Replies with the XML Metadata SPSSODescriptor."""
        source: SAMLSource = get_object_or_404(SAMLSource, slug=source_slug)
        metadata = MetadataProcessor(source, request).build_entity_descriptor()
        return HttpResponse(metadata, content_type="text/xml")


class DSView(View):
    """Render a simple IdP selector page for a SAML source."""

    def get(self, request: HttpRequest, source_slug: str) -> HttpResponse:
        """List enabled IdPs and link to login with entityID selection."""
        source: SAMLSource = get_object_or_404(SAMLSource, slug=source_slug, enabled=True)
        idps = source.identity_providers.filter(enabled=True).order_by("name", "entity_id")

        next_url = request.GET.get("next", "")
        target = request.GET.get("target", "")
        rows = []
        for idp in idps:
            params = {"SAMLDS": "1", "entityID": idp.entity_id}
            if next_url:
                params["next"] = next_url
            if target:
                params["target"] = target
            href = f"/source/saml/{escape(source.slug)}/?{urlencode(params)}"

            label = escape(idp.name or idp.entity_id)
            eid = escape(idp.entity_id)
            rows.append(f"""
                <li style="display:flex; gap:12px; align-items:center; padding:8px 0; border-bottom:1px solid #eee;">
                  <div style="flex:1; min-width:0;">
                    <div style="font-weight:600; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">{label}</div>
                    <div style="font-family:monospace; font-size:12px; opacity:.75; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">{eid}</div>
                  </div>
                  <a href="{href}" style="padding:6px 10px; border:1px solid #999; border-radius:6px; text-decoration:none;">Login</a>
                </li>
                """)  # noqa: E501

        html = f"""
        <!doctype html>
        <html>
          <head>
            <meta charset="utf-8">
            <title>DS: {escape(source.name)}</title>
            <meta name="viewport" content="width=device-width, initial-scale=1">
          </head>
          <body style="font-family:system-ui, -apple-system, sans-serif; margin:24px; max-width:900px;">
            <h1 style="margin:0 0 6px 0;">IdP Selector</h1>
            <div style="opacity:.75; margin-bottom:18px;">
              Source: <strong>{escape(source.name)}</strong> (slug: <code>{escape(source.slug)}</code>)
            </div>

            <div style="margin-bottom:12px; opacity:.8;">
              Click an IdP to start login via <code>?SAMLDS=1&amp;entityID=...</code>
            </div>

            <ul style="list-style:none; padding:0; margin:0;">
              {"".join(rows) if rows else "<li>No enabled IdPs.</li>"}
            </ul>
          </body>
        </html>
        """  # noqa: E501
        return HttpResponse(html)
