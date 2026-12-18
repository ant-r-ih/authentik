import { propertyMappingsProvider, propertyMappingsSelector } from "./SAMLProviderFormHelpers.js";
import "#components/ak-switch-input";
import "#elements/ak-dual-select/ak-dual-select-dynamic-selected-provider";
import "#elements/forms/HorizontalFormElement";

import { aki } from "#common/api/client";

import { DualSelectPair } from "#elements/ak-dual-select/types";

import {
    BaseSAMLFederatedEntitiesTab,
    SAMLFederatedApplyRequest,
    SAMLFederatedEntityLabels,
    SAMLFederatedPreviewRequest,
} from "#admin/common/BaseSAMLFederatedEntitiesTab";

import {
    PatchedSAMLSPRequest,
    ProvidersApi,
    SAMLBindingsEnum,
    SAMLProvider,
    SAMLSP,
    SAMLSPPreviewItem,
} from "@goauthentik/api";

import { msg } from "@lit/localize";
import { html, nothing, TemplateResult } from "lit";
import { customElement, state } from "lit/decorators.js";

@customElement("ak-provider-saml-sp-tab")
export class SAMLProviderSPTab extends BaseSAMLFederatedEntitiesTab<
    SAMLProvider,
    SAMLSP,
    SAMLSPPreviewItem,
    PatchedSAMLSPRequest
> {
    @state()
    editAcsUrl = "";

    @state()
    editSpBinding: SAMLBindingsEnum = SAMLBindingsEnum.Post;

    @state()
    editSlsUrl = "";

    @state()
    editSlsBinding: SAMLBindingsEnum = SAMLBindingsEnum.Redirect;

    @state()
    editAuthnRequestsSigned = false;

    @state()
    editWantAssertionsSigned = false;

    @state()
    editPropertyMappingsOverride = false;

    @state()
    editPropertyMappings: string[] = [];

    protected readonly idPrefix = "sp";

    protected readonly tableAriaLabel = "Service Providers table";

    protected get labels(): SAMLFederatedEntityLabels {
        return {
            loadListFailed: msg("Failed to load Service Providers."),
            loadSettingsFailed: msg("Failed to load Service Provider settings."),
            selectAtLeastOne: msg("Select at least one Service Provider."),
            updateFailed: msg("Failed to update Service Provider."),
            settingsUpdated: msg("Service Provider settings updated."),
            updateSettingsFailed: msg("Failed to update Service Provider settings."),
            deletedOne: msg("Service Provider deleted."),
            deletedMany: msg("Service Providers deleted."),
            someNotDeleted: msg("Some Service Providers could not be deleted."),
            deleteFailed: msg("Failed to delete Service Provider."),
            loadingList: msg("Loading Service Providers..."),
            emptyList: msg("No Service Providers configured yet."),
            editSettingsAriaLabel: msg("Edit Service Provider settings"),
            ringBoundHelp: msg("This ring is bound to this service provider."),
            editModalTitle: msg("Update Service Provider settings"),
            deleteConfirmOne: msg("Are you sure you want to delete this Service Provider?"),
            deleteConfirmMany: msg("Are you sure you want to delete these Service Providers?"),
            deleteModalTitle: msg("Delete Service Provider"),
            deleteAllBlocked: msg(
                "A federation keeps at least one Service Provider, so all of them cannot be deleted. To remove them all, delete the provider instead.",
            ),
            currentListTitle: msg("Current Service Providers"),
            encryptionKpLabel: msg("Encryption certificate"),
        };
    }

    protected hasParentKey(parent?: SAMLProvider): parent is SAMLProvider {
        return Boolean(parent?.pk);
    }

    protected apiListPage(parent: SAMLProvider, page: number) {
        return aki(ProvidersApi).providersSamlServiceProvidersList({
            id: parent.pk,
            page,
            pageSize: 100,
        });
    }

    protected apiRetrieve(parent: SAMLProvider, uuid: string): Promise<SAMLSP> {
        return aki(ProvidersApi).providersSamlServiceProvidersRetrieve({
            id: parent.pk,
            spId: uuid,
        });
    }

    protected apiPartialUpdate(
        parent: SAMLProvider,
        uuid: string,
        patch: PatchedSAMLSPRequest,
    ): Promise<SAMLSP> {
        return aki(ProvidersApi).providersSamlServiceProvidersPartialUpdate({
            id: parent.pk,
            spId: uuid,
            patchedSAMLSPRequest: patch,
        });
    }

    protected apiDestroy(parent: SAMLProvider, uuid: string): Promise<void> {
        return aki(ProvidersApi).providersSamlServiceProvidersDestroy({
            id: parent.pk,
            spId: uuid,
        });
    }

    protected apiPreview(parent: SAMLProvider, request: SAMLFederatedPreviewRequest) {
        return aki(ProvidersApi).providersSamlServiceProvidersPreviewCreate({
            id: parent.pk,
            sAMLSPPreviewRequest: request,
        });
    }

    protected apiApply(parent: SAMLProvider, request: SAMLFederatedApplyRequest) {
        return aki(ProvidersApi).providersSamlServiceProvidersApplyCreate({
            id: parent.pk,
            sAMLSPApplyRequest: request,
        });
    }

    private normalizeBindingToken(
        value: string | undefined,
        fallback: SAMLBindingsEnum,
    ): SAMLBindingsEnum {
        const token = (value || "").trim().toLowerCase();

        if (token === SAMLBindingsEnum.Redirect || token.endsWith("http-redirect")) {
            return SAMLBindingsEnum.Redirect;
        }

        if (token === SAMLBindingsEnum.Post || token.endsWith("http-post")) {
            return SAMLBindingsEnum.Post;
        }

        return fallback;
    }

    protected loadEditState(sp: SAMLSP): void {
        this.editAcsUrl = sp.acsUrl || "";
        this.editSpBinding = this.normalizeBindingToken(sp.spBinding, SAMLBindingsEnum.Post);
        this.editSlsUrl = sp.slsUrl || "";
        this.editSlsBinding = this.normalizeBindingToken(sp.slsBinding, SAMLBindingsEnum.Redirect);
        this.editAuthnRequestsSigned = Boolean(sp.authnRequestsSigned);
        this.editWantAssertionsSigned = Boolean(sp.wantAssertionsSigned);
        this.editPropertyMappingsOverride = Boolean(sp.propertyMappingsOverride);
        this.editPropertyMappings = Array.isArray(sp.propertyMappings) ? sp.propertyMappings : [];
    }

    protected buildEnabledPatch(enabled: boolean): PatchedSAMLSPRequest {
        return { enabled };
    }

    protected buildEditPatch(): PatchedSAMLSPRequest {
        return {
            ...this.buildCommonEditPatch(),
            acsUrl: this.editAcsUrl,
            spBinding: this.editSpBinding,
            slsUrl: this.editSlsUrl,
            slsBinding: this.editSlsBinding,
            authnRequestsSigned: this.editAuthnRequestsSigned,
            wantAssertionsSigned: this.editWantAssertionsSigned,
            propertyMappingsOverride: this.editPropertyMappingsOverride,
            propertyMappings: this.editPropertyMappings,
        };
    }

    private onPropertyMappingsChange(event: CustomEvent<{ value?: DualSelectPair[] }>): void {
        const selected = event.detail?.value || [];

        this.editPropertyMappings = selected
            .map((entry) => String(entry[0] || ""))
            .filter((pk) => pk.length > 0);
    }

    protected renderProtocolFields(): TemplateResult {
        return html`<div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-sp-acs-url">
                    <span class="pf-c-form__label-text">${msg("ACS URL")}</span>
                </label>
                <input
                    id="edit-sp-acs-url"
                    class="pf-c-form-control"
                    type="url"
                    required
                    .value=${this.editAcsUrl}
                    @input=${(event: Event) => {
                        const target = event.currentTarget as HTMLInputElement;
                        this.editAcsUrl = target.value;
                    }}
                />
            </div>
            <div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-sp-binding">
                    <span class="pf-c-form__label-text">${msg("ACS binding")}</span>
                </label>
                <select
                    id="edit-sp-binding"
                    class="pf-c-form-control"
                    @change=${(event: Event) => {
                        const target = event.currentTarget as HTMLSelectElement;

                        this.editSpBinding = this.normalizeBindingToken(
                            target.value,
                            SAMLBindingsEnum.Post,
                        );
                    }}
                >
                    <option
                        value=${SAMLBindingsEnum.Redirect}
                        ?selected=${this.editSpBinding === SAMLBindingsEnum.Redirect}
                    >
                        ${msg("Redirect")}
                    </option>
                    <option
                        value=${SAMLBindingsEnum.Post}
                        ?selected=${this.editSpBinding === SAMLBindingsEnum.Post}
                    >
                        ${msg("Post")}
                    </option>
                </select>
            </div>
            <ak-switch-input
                label=${msg("Authn request signed")}
                .checked=${this.editAuthnRequestsSigned}
                help=${msg("Mark this service provider as sending signed AuthnRequests.")}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editAuthnRequestsSigned = target.checked;
                }}
            ></ak-switch-input>
            <ak-switch-input
                label=${msg("Want assertions signed")}
                .checked=${this.editWantAssertionsSigned}
                help=${msg("Require signed assertions for this service provider.")}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editWantAssertionsSigned = target.checked;
                }}
            ></ak-switch-input>
            <div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-sp-sls-url">
                    <span class="pf-c-form__label-text">${msg("SLS URL")}</span>
                </label>
                <input
                    id="edit-sp-sls-url"
                    class="pf-c-form-control"
                    type="url"
                    .value=${this.editSlsUrl}
                    @input=${(event: Event) => {
                        const target = event.currentTarget as HTMLInputElement;
                        this.editSlsUrl = target.value;
                    }}
                />
            </div>
            <div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-sp-sls-binding">
                    <span class="pf-c-form__label-text">${msg("SLS binding")}</span>
                </label>
                <select
                    id="edit-sp-sls-binding"
                    class="pf-c-form-control"
                    @change=${(event: Event) => {
                        const target = event.currentTarget as HTMLSelectElement;

                        this.editSlsBinding = this.normalizeBindingToken(
                            target.value,
                            SAMLBindingsEnum.Redirect,
                        );
                    }}
                >
                    <option
                        value=${SAMLBindingsEnum.Redirect}
                        ?selected=${this.editSlsBinding === SAMLBindingsEnum.Redirect}
                    >
                        ${msg("Redirect")}
                    </option>
                    <option
                        value=${SAMLBindingsEnum.Post}
                        ?selected=${this.editSlsBinding === SAMLBindingsEnum.Post}
                    >
                        ${msg("Post")}
                    </option>
                </select>
            </div>`;
    }

    protected override renderExtraMetadataControls(): TemplateResult {
        return html`<ak-switch-input
                label=${msg("Property mappings override")}
                .checked=${this.editPropertyMappingsOverride}
                help=${msg(
                    "Use local property mappings; otherwise inherit mappings from the parent provider.",
                )}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editPropertyMappingsOverride = target.checked;

                    // Start from the parent provider's mappings, so the override isn't saved empty
                    if (target.checked && this.editPropertyMappings.length === 0) {
                        this.editPropertyMappings = [...(this.parent?.propertyMappings ?? [])];
                    }
                }}
            ></ak-switch-input>
            ${
                this.editPropertyMappingsOverride
                    ? html`<ak-form-element-horizontal
                          label=${msg("Property mappings")}
                          name="editPropertyMappings"
                      >
                          <ak-dual-select-dynamic-selected
                              .provider=${propertyMappingsProvider}
                              .selector=${propertyMappingsSelector(this.editPropertyMappings)}
                              available-label=${msg("Available User Property Mappings")}
                              selected-label=${msg("Selected User Property Mappings")}
                              @ak-dual-select-change=${(
                                  event: CustomEvent<{ value?: DualSelectPair[] }>,
                              ) => this.onPropertyMappingsChange(event)}
                          ></ak-dual-select-dynamic-selected>
                      </ak-form-element-horizontal>`
                    : nothing
            }`;
    }
}

declare global {
    interface HTMLElementTagNameMap {
        "ak-provider-saml-sp-tab": SAMLProviderSPTab;
    }
}
