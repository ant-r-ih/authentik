import "#components/ak-switch-input";
import { aki } from "#common/api/client";

import {
    BaseSAMLFederatedEntitiesTab,
    SAMLFederatedApplyRequest,
    SAMLFederatedEntityLabels,
    SAMLFederatedPreviewRequest,
} from "#admin/common/BaseSAMLFederatedEntitiesTab";

import {
    BindingTypeEnum,
    DigestAlgorithmEnum,
    PatchedSAMLIDPRequest,
    SAMLIDP,
    SAMLIDPPreviewItem,
    SAMLSource,
    SignatureAlgorithmEnum,
    SourcesApi,
} from "@goauthentik/api";

import { msg } from "@lit/localize";
import { html, TemplateResult } from "lit";
import { customElement, state } from "lit/decorators.js";

@customElement("ak-source-saml-idp-tab")
export class SAMLSourceIDPTab extends BaseSAMLFederatedEntitiesTab<
    SAMLSource,
    SAMLIDP,
    SAMLIDPPreviewItem,
    PatchedSAMLIDPRequest
> {
    @state()
    editSsoUrl = "";

    @state()
    editBindingType: BindingTypeEnum = BindingTypeEnum.Post;

    @state()
    editSloUrl = "";

    @state()
    editAllowIdpInitiated = false;

    @state()
    editSignedAssertion = false;

    @state()
    editSignedResponse = false;

    @state()
    editDigestAlgorithm: DigestAlgorithmEnum = DigestAlgorithmEnum.HttpWwwW3Org200104Xmlencsha256;

    @state()
    editSignatureAlgorithm: SignatureAlgorithmEnum =
        SignatureAlgorithmEnum.HttpWwwW3Org200104XmldsigMorersaSha256;

    protected readonly idPrefix = "idp";

    protected readonly tableAriaLabel = "Identity Providers table";

    protected get labels(): SAMLFederatedEntityLabels {
        return {
            loadListFailed: msg("Failed to load Identity Providers."),
            loadSettingsFailed: msg("Failed to load Identity Provider settings."),
            selectAtLeastOne: msg("Select at least one Identity Provider."),
            updateFailed: msg("Failed to update Identity Provider."),
            settingsUpdated: msg("Identity Provider settings updated."),
            updateSettingsFailed: msg("Failed to update Identity Provider settings."),
            deletedOne: msg("Identity Provider deleted."),
            deletedMany: msg("Identity Providers deleted."),
            someNotDeleted: msg("Some Identity Providers could not be deleted."),
            deleteFailed: msg("Failed to delete Identity Provider."),
            loadingList: msg("Loading Identity Providers..."),
            emptyList: msg("No Identity Providers configured yet."),
            editSettingsAriaLabel: msg("Edit Identity Provider settings"),
            ringBoundHelp: msg("This ring is bound to this identity provider."),
            editModalTitle: msg("Update Identity Provider settings"),
            deleteConfirmOne: msg("Are you sure you want to delete this Identity Provider?"),
            deleteConfirmMany: msg("Are you sure you want to delete these Identity Providers?"),
            deleteModalTitle: msg("Delete Identity Provider"),
            deleteAllBlocked: msg(
                "A federation keeps at least one Identity Provider, so all of them cannot be deleted. To remove them all, delete the source instead.",
            ),
            currentListTitle: msg("Current Identity Providers"),
            encryptionKpLabel: msg("Encryption keypair"),
        };
    }

    protected hasParentKey(parent?: SAMLSource): parent is SAMLSource {
        return Boolean(parent?.slug);
    }

    protected apiListPage(parent: SAMLSource, page: number) {
        return aki(SourcesApi).sourcesSamlIdentityProvidersList({
            slug: parent.slug,
            page,
            pageSize: 100,
        });
    }

    protected apiRetrieve(parent: SAMLSource, uuid: string): Promise<SAMLIDP> {
        return aki(SourcesApi).sourcesSamlIdentityProvidersRetrieve({
            slug: parent.slug,
            idpId: uuid,
        });
    }

    protected apiPartialUpdate(
        parent: SAMLSource,
        uuid: string,
        patch: PatchedSAMLIDPRequest,
    ): Promise<SAMLIDP> {
        return aki(SourcesApi).sourcesSamlIdentityProvidersPartialUpdate({
            slug: parent.slug,
            idpId: uuid,
            patchedSAMLIDPRequest: patch,
        });
    }

    protected apiDestroy(parent: SAMLSource, uuid: string): Promise<void> {
        return aki(SourcesApi).sourcesSamlIdentityProvidersDestroy({
            slug: parent.slug,
            idpId: uuid,
        });
    }

    protected apiPreview(parent: SAMLSource, request: SAMLFederatedPreviewRequest) {
        return aki(SourcesApi).sourcesSamlIdentityProvidersPreviewCreate({
            slug: parent.slug,
            sAMLIDPPreviewRequest: request,
        });
    }

    protected apiApply(parent: SAMLSource, request: SAMLFederatedApplyRequest) {
        return aki(SourcesApi).sourcesSamlIdentityProvidersApplyCreate({
            slug: parent.slug,
            sAMLIDPApplyRequest: request,
        });
    }

    private normalizeBindingToken(
        value: string | undefined,
        fallback: BindingTypeEnum,
    ): BindingTypeEnum {
        const token = (value || "").trim().toLowerCase();

        if (token === "redirect" || token === "http-redirect" || token.endsWith("http-redirect")) {
            return BindingTypeEnum.Redirect;
        }

        if (
            token === "post" ||
            token === "post_auto" ||
            token === "http-post" ||
            token.endsWith("http-post")
        ) {
            return BindingTypeEnum.Post;
        }

        return fallback;
    }

    protected loadEditState(idp: SAMLIDP): void {
        this.editSsoUrl = idp.ssoUrl || "";
        this.editBindingType = this.normalizeBindingToken(idp.bindingType, BindingTypeEnum.Post);
        this.editSloUrl = idp.sloUrl || "";
        this.editAllowIdpInitiated = Boolean(idp.allowIdpInitiated);
        this.editSignedAssertion = Boolean(idp.signedAssertion);
        this.editSignedResponse = Boolean(idp.signedResponse);

        this.editDigestAlgorithm =
            idp.digestAlgorithm || DigestAlgorithmEnum.HttpWwwW3Org200104Xmlencsha256;

        this.editSignatureAlgorithm =
            idp.signatureAlgorithm || SignatureAlgorithmEnum.HttpWwwW3Org200104XmldsigMorersaSha256;
    }

    protected buildEnabledPatch(enabled: boolean): PatchedSAMLIDPRequest {
        return { enabled };
    }

    protected buildEditPatch(): PatchedSAMLIDPRequest {
        return {
            ...this.buildCommonEditPatch(),
            ssoUrl: this.editSsoUrl,
            bindingType: this.editBindingType,
            sloUrl: this.editSloUrl || null,
            allowIdpInitiated: this.editAllowIdpInitiated,
            signedAssertion: this.editSignedAssertion,
            signedResponse: this.editSignedResponse,
            digestAlgorithm: this.editDigestAlgorithm,
            signatureAlgorithm: this.editSignatureAlgorithm,
        };
    }

    protected renderProtocolFields(): TemplateResult {
        return html`<div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-idp-sso-url">
                    <span class="pf-c-form__label-text">${msg("SSO URL")}</span>
                </label>
                <input
                    id="edit-idp-sso-url"
                    class="pf-c-form-control"
                    type="url"
                    required
                    .value=${this.editSsoUrl}
                    @input=${(event: Event) => {
                        const target = event.currentTarget as HTMLInputElement;
                        this.editSsoUrl = target.value;
                    }}
                />
            </div>
            <div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-idp-binding">
                    <span class="pf-c-form__label-text">${msg("SSO binding")}</span>
                </label>
                <select
                    id="edit-idp-binding"
                    class="pf-c-form-control"
                    @change=${(event: Event) => {
                        const target = event.currentTarget as HTMLSelectElement;

                        this.editBindingType = this.normalizeBindingToken(
                            target.value,
                            BindingTypeEnum.Post,
                        );
                    }}
                >
                    <option
                        value=${BindingTypeEnum.Redirect}
                        ?selected=${this.editBindingType === BindingTypeEnum.Redirect}
                    >
                        ${msg("Redirect")}
                    </option>
                    <option
                        value=${BindingTypeEnum.Post}
                        ?selected=${this.editBindingType === BindingTypeEnum.Post}
                    >
                        ${msg("Post")}
                    </option>
                </select>
            </div>
            <ak-switch-input
                label=${msg("Allow IDP-initiated logins")}
                .checked=${this.editAllowIdpInitiated}
                help=${msg(
                    "Allows authentication flows initiated by the IdP. This can be a security risk, as no validation of the request ID is done.",
                )}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editAllowIdpInitiated = target.checked;
                }}
            ></ak-switch-input>
            <ak-switch-input
                label=${msg("Verify assertion signature")}
                .checked=${this.editSignedAssertion}
                help=${msg(
                    "When enabled, authentik will look for a Signature inside of the Assertion element.",
                )}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editSignedAssertion = target.checked;
                }}
            ></ak-switch-input>
            <ak-switch-input
                label=${msg("Verify response signature")}
                .checked=${this.editSignedResponse}
                help=${msg(
                    "When enabled, authentik will look for a Signature inside of the Response element.",
                )}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editSignedResponse = target.checked;
                }}
            ></ak-switch-input>
            <div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-idp-slo-url">
                    <span class="pf-c-form__label-text">${msg("SLO URL")}</span>
                </label>
                <input
                    id="edit-idp-slo-url"
                    class="pf-c-form-control"
                    type="url"
                    .value=${this.editSloUrl}
                    @input=${(event: Event) => {
                        const target = event.currentTarget as HTMLInputElement;
                        this.editSloUrl = target.value;
                    }}
                />
            </div>
            <div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-idp-digest-algorithm">
                    <span class="pf-c-form__label-text">${msg("Digest algorithm")}</span>
                </label>
                <select
                    id="edit-idp-digest-algorithm"
                    class="pf-c-form-control"
                    @change=${(event: Event) => {
                        const target = event.currentTarget as HTMLSelectElement;
                        this.editDigestAlgorithm = target.value as DigestAlgorithmEnum;
                    }}
                >
                    ${Object.values(DigestAlgorithmEnum).map(
                        (algorithm) =>
                            html`<option
                                value=${algorithm}
                                ?selected=${this.editDigestAlgorithm === algorithm}
                            >
                                ${algorithm}
                            </option>`,
                    )}
                </select>
            </div>
            <div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-idp-signature-algorithm">
                    <span class="pf-c-form__label-text">${msg("Signature algorithm")}</span>
                </label>
                <select
                    id="edit-idp-signature-algorithm"
                    class="pf-c-form-control"
                    @change=${(event: Event) => {
                        const target = event.currentTarget as HTMLSelectElement;
                        this.editSignatureAlgorithm = target.value as SignatureAlgorithmEnum;
                    }}
                >
                    ${Object.values(SignatureAlgorithmEnum).map(
                        (algorithm) =>
                            html`<option
                                value=${algorithm}
                                ?selected=${this.editSignatureAlgorithm === algorithm}
                            >
                                ${algorithm}
                            </option>`,
                    )}
                </select>
            </div>`;
    }
}

declare global {
    interface HTMLElementTagNameMap {
        "ak-source-saml-idp-tab": SAMLSourceIDPTab;
    }
}
