import "#admin/common/ak-crypto-keyring-manager-form";
import "#components/ak-radio-input";
import "#components/ak-file-search-input";
import "#components/ak-switch-input";
import "#elements/buttons/SpinnerButton/index";
import "#elements/forms/HorizontalFormElement";
import "#elements/forms/ModalForm";
import PFAlert from "@patternfly/patternfly/components/Alert/alert.css";
import PFBackdrop from "@patternfly/patternfly/components/Backdrop/backdrop.css";
import PFButton from "@patternfly/patternfly/components/Button/button.css";
import PFForm from "@patternfly/patternfly/components/Form/form.css";
import PFFormControl from "@patternfly/patternfly/components/FormControl/form-control.css";
import PFLabel from "@patternfly/patternfly/components/Label/label.css";
import PFList from "@patternfly/patternfly/components/List/list.css";
import PFModalBox from "@patternfly/patternfly/components/ModalBox/modal-box.css";
import PFSwitch from "@patternfly/patternfly/components/Switch/switch.css";
import PFTable from "@patternfly/patternfly/components/Table/table.css";
import PFTitle from "@patternfly/patternfly/components/Title/title.css";
import PFBullseye from "@patternfly/patternfly/layouts/Bullseye/bullseye.css";

import { PFSize } from "#common/enums";
import { isResponseErrorLike } from "#common/errors/network";
import { MessageLevel } from "#common/messages";

import { AKElement } from "#elements/Base";
import { SearchSelectChangeEvent } from "#elements/forms/SearchSelect/events";
import { showMessage } from "#elements/messages/MessageContainer";

import { AKCertificateSearch } from "#admin/common/AKCertificateSearch";

import {
    ApplyPolicyEnum,
    CertificateKeyPair,
    InputModeEnum,
    Pagination,
    SAMLNameIDPolicyEnum,
    UsageEnum,
} from "@goauthentik/api";

import { msg } from "@lit/localize";
import { CSSResult, html, nothing, PropertyValues, TemplateResult } from "lit";
import { property, state } from "lit/decorators.js";

/**
 * Fields shared by federated SAML entities (`SAMLIDP`, `SAMLSP`) that the base tab reads.
 */
export interface SAMLFederatedEntity {
    readonly uuid: string;
    name?: string;
    entityId: string;
    enabled?: boolean;
    readonly metadataSnapshot?: unknown;
    nameIdPolicy?: SAMLNameIDPolicyEnum;
    verificationKp?: string | null;
    signingKp?: string | null;
    encryptionKp?: string | null;
    verificationKpRing?: string | null;
    signingKpRing?: string | null;
    encryptionKpRing?: string | null;
    verificationKpOverride?: boolean;
    signingKpOverride?: boolean;
    encryptionKpOverride?: boolean;
    freezeVerificationKp?: boolean;
    freezeSigningKp?: boolean;
    freezeEncryptionKp?: boolean;
    localOverrideSet?: boolean;
}

/**
 * Fields shared by metadata preview items (`SAMLIDPPreviewItem`, `SAMLSPPreviewItem`).
 */
export interface SAMLFederatedPreviewItem {
    metadata: {
        entityId: string;
        displayName?: string | null;
    };
    compare: {
        _exists: boolean;
        runtimeChanged: boolean;
        certChanged: boolean;
        runtimeDeviated: boolean;
        certDeviated: boolean;
        runtimeDiffFields?: Array<string>;
        certDiffFields?: Array<string>;
    };
}

/**
 * Fields shared by metadata apply responses (`SAMLIDPApplyResponse`, `SAMLSPApplyResponse`).
 */
export interface SAMLFederatedApplyResponse {
    summary: {
        created: number;
        updated: number;
        skipped: number;
    };
    results: Array<{
        entityId: string;
        status: string;
        reason?: string | null;
    }>;
}

export interface SAMLFederatedPreviewRequest {
    inputMode: InputModeEnum;
    fileRef: string;
    signingCertificate?: string;
}

export interface SAMLFederatedApplyRequest extends SAMLFederatedPreviewRequest {
    entityIds: string[];
    applyPolicy: ApplyPolicyEnum;
    createMissingRings: boolean;
}

/**
 * Edit modal fields shared by every entity kind. Subclasses spread this into their update patch.
 */
export interface SAMLFederatedCommonPatch {
    enabled: boolean;
    nameIdPolicy: SAMLNameIDPolicyEnum;
    verificationKp: string | null;
    signingKp: string | null;
    encryptionKp: string | null;
    verificationKpRing: string | null;
    signingKpRing: string | null;
    encryptionKpRing: string | null;
    verificationKpOverride: boolean;
    signingKpOverride: boolean;
    encryptionKpOverride: boolean;
    freezeVerificationKp: boolean;
    freezeSigningKp: boolean;
    freezeEncryptionKp: boolean;
    localOverrideSet: boolean;
}

/**
 * User-facing strings that name the entity kind. Each subclass returns literal `msg()` calls so
 * lit-localize can extract them.
 */
export interface SAMLFederatedEntityLabels {
    loadListFailed: string;
    loadSettingsFailed: string;
    selectAtLeastOne: string;
    updateFailed: string;
    settingsUpdated: string;
    updateSettingsFailed: string;
    deletedOne: string;
    deletedMany: string;
    someNotDeleted: string;
    deleteFailed: string;
    loadingList: string;
    emptyList: string;
    editSettingsAriaLabel: string;
    ringBoundHelp: string;
    editModalTitle: string;
    deleteConfirmOne: string;
    deleteConfirmMany: string;
    deleteModalTitle: string;
    /** Shown instead of the confirmation when the selection covers every entity. */
    deleteAllBlocked: string;
    currentListTitle: string;
    encryptionKpLabel: string;
}

type PreviewRow<TPreviewItem> = {
    item: TPreviewItem;
    selected: boolean;
};

type KeyMode = "kp" | "ring";

const keyModeOptions = [
    { label: msg("Single keypair"), value: "kp", default: true },
    { label: msg("Key ring"), value: "ring" },
];

/**
 * Base tab for managing the federated SAML entities of a parent object, e.g. the IdPs of a SAML
 * source or the SPs of a SAML provider: list, metadata import (preview/apply), enable toggle,
 * bulk delete and an edit modal. Subclasses provide the API calls, the labels and the
 * entity-specific edit fields.
 *
 * @property {TParent} parent - The object owning the entities.
 */
export abstract class BaseSAMLFederatedEntitiesTab<
    TParent extends object,
    TEntity extends SAMLFederatedEntity,
    TPreviewItem extends SAMLFederatedPreviewItem,
    TPatch extends object,
> extends AKElement {
    @property({ attribute: false })
    parent?: TParent;

    @state()
    currentEntities: TEntity[] = [];

    @state()
    currentSearch = "";

    @state()
    selectedCurrentUuids: string[] = [];

    @state()
    previewRows: PreviewRow<TPreviewItem>[] = [];

    @state()
    previewSearch = "";

    @state()
    fileRef = "";

    @state()
    signingCertificate?: string;

    @state()
    applyPolicy: ApplyPolicyEnum = ApplyPolicyEnum.IfNotDeviated;

    @state()
    createMissingRings = true;

    @state()
    loadingCurrent = false;

    @state()
    previewLoading = false;

    @state()
    applyLoading = false;

    @state()
    applyResult?: SAMLFederatedApplyResponse;

    @state()
    updatingUuid?: string;

    @state()
    importModalOpen = false;

    @state()
    editingEntity?: TEntity;

    @state()
    editSaving = false;

    @state()
    openingEditUuid?: string;

    @state()
    editEnabled = true;

    @state()
    editNameIdPolicy: SAMLNameIDPolicyEnum =
        SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml11NameidFormatUnspecified;

    @state()
    editVerificationKp?: string;

    @state()
    editSigningKp?: string;

    @state()
    editEncryptionKp?: string;

    @state()
    editVerificationKpRing = "";

    @state()
    editSigningKpRing = "";

    @state()
    editEncryptionKpRing = "";

    @state()
    editVerificationKeyMode: KeyMode = "kp";

    @state()
    editSigningKeyMode: KeyMode = "kp";

    @state()
    editEncryptionKeyMode: KeyMode = "kp";

    @state()
    editVerificationKpOverride = false;

    @state()
    editSigningKpOverride = false;

    @state()
    editEncryptionKpOverride = false;

    @state()
    editFreezeVerificationKp = false;

    @state()
    editFreezeSigningKp = false;

    @state()
    editFreezeEncryptionKp = false;

    @state()
    editLocalOverrideSet = false;

    @state()
    deletingEntities: TEntity[] = [];

    @state()
    deleteLoading = false;

    static styles: CSSResult[] = [
        PFAlert,
        PFBackdrop,
        PFButton,
        PFForm,
        PFFormControl,
        PFLabel,
        PFList,
        PFModalBox,
        PFSwitch,
        PFTable,
        PFTitle,
        PFBullseye,
    ];

    //#region Abstract hooks

    /** Prefix for element ids, e.g. `idp` gives `edit-idp-name`. */
    protected abstract readonly idPrefix: string;

    /** `aria-label` of the current entities table (not localized). */
    protected abstract readonly tableAriaLabel: string;

    /** User-facing strings naming the entity kind. Return literal `msg()` calls. */
    protected abstract get labels(): SAMLFederatedEntityLabels;

    /** Whether the parent is set and has the key the API calls need. */
    protected abstract hasParentKey(parent?: TParent): parent is TParent;

    protected abstract apiListPage(
        parent: TParent,
        page: number,
    ): Promise<{ results: TEntity[]; pagination: Pagination }>;

    protected abstract apiRetrieve(parent: TParent, uuid: string): Promise<TEntity>;

    protected abstract apiPartialUpdate(
        parent: TParent,
        uuid: string,
        patch: TPatch,
    ): Promise<TEntity>;

    protected abstract apiDestroy(parent: TParent, uuid: string): Promise<void>;

    protected abstract apiPreview(
        parent: TParent,
        request: SAMLFederatedPreviewRequest,
    ): Promise<{ results: TPreviewItem[] }>;

    protected abstract apiApply(
        parent: TParent,
        request: SAMLFederatedApplyRequest,
    ): Promise<SAMLFederatedApplyResponse>;

    /** Load the entity-specific edit state from a freshly retrieved entity. */
    protected abstract loadEditState(entity: TEntity): void;

    /** Entity-specific fields of the "Protocol settings" section, before the NameID policy. */
    protected abstract renderProtocolFields(): TemplateResult;

    /** Full update patch for the edit modal; spread `buildCommonEditPatch()` into it. */
    protected abstract buildEditPatch(): TPatch;

    /** Patch that only toggles `enabled`. */
    protected abstract buildEnabledPatch(enabled: boolean): TPatch;

    /** Extra controls after "Local override set" in the "Metadata controls" section. */
    protected renderExtraMetadataControls(): TemplateResult | typeof nothing {
        return nothing;
    }

    //#endregion

    protected updated(changedProperties: PropertyValues<this>): void {
        if (!changedProperties.has("parent")) {
            return;
        }

        if (!this.hasParentKey(this.parent)) {
            return;
        }

        this.fetchCurrentEntities();
    }

    private async fetchCurrentEntities(): Promise<void> {
        if (!this.hasParentKey(this.parent)) {
            this.currentEntities = [];

            return;
        }

        this.loadingCurrent = true;

        try {
            const all: TEntity[] = [];
            let page = 1;

            for (;;) {
                const response = await this.apiListPage(this.parent, page);

                const rows = Array.isArray(response.results) ? response.results : [];
                all.push(...rows);

                if (response.pagination.current >= response.pagination.totalPages) {
                    break;
                }

                page += 1;
            }

            this.currentEntities = all;

            const availableUuids = new Set(
                all
                    .map((entry) => entry.uuid)
                    .filter((entryUuid): entryUuid is string => Boolean(entryUuid)),
            );

            this.selectedCurrentUuids = this.selectedCurrentUuids.filter((entryUuid) =>
                availableUuids.has(entryUuid),
            );
        } catch (error) {
            if (isResponseErrorLike(error) && error.response.status === 404) {
                this.currentEntities = [];
                this.selectedCurrentUuids = [];

                return;
            }

            showMessage({
                level: MessageLevel.error,
                message: this.labels.loadListFailed,
                description: String(error),
            });
        } finally {
            this.loadingCurrent = false;
        }
    }

    private onFileRefChange(event: CustomEvent<{ value?: { name?: string } | null }>): void {
        const selected = event.detail?.value;
        this.fileRef = selected?.name ?? "";
    }

    private onSigningCertificateInput(event: Event): void {
        this.signingCertificate =
            (event as SearchSelectChangeEvent<CertificateKeyPair>).detail.value?.pk ?? undefined;
    }

    private isChanged(item: TPreviewItem): boolean {
        return !item.compare._exists || item.compare.runtimeChanged || item.compare.certChanged;
    }

    private compareStateLabel(item: TPreviewItem): string {
        if (!item.compare._exists) {
            return msg("NEW");
        }

        if (item.compare.runtimeChanged || item.compare.certChanged) {
            return msg("UPDATED");
        }

        return msg("UNCHANGED");
    }

    private compareStateVariant(item: TPreviewItem): "green" | "blue" | "grey" {
        if (!item.compare._exists) {
            return "green";
        }

        if (item.compare.runtimeChanged || item.compare.certChanged) {
            return "blue";
        }

        return "grey";
    }

    private hasSelectedPreviewRows(): boolean {
        return this.previewRows.some((row) => row.selected);
    }

    private areAllPreviewRowsSelected(): boolean {
        return this.previewRows.length > 0 && this.previewRows.every((row) => row.selected);
    }

    private setAllPreviewRows(selected: boolean): void {
        this.previewRows = this.previewRows.map((row) => ({ ...row, selected }));
    }

    private getDisplayNameForItem(item: TPreviewItem): string {
        return (item.metadata.displayName || "").trim() || item.metadata.entityId;
    }

    private getSnapshotDisplayName(entity: TEntity): string {
        const snapshot = entity.metadataSnapshot;

        if (!snapshot || typeof snapshot !== "object") {
            return "";
        }

        const snapshotRecord = snapshot as { runtime?: unknown; display_name?: unknown };
        const runtime = snapshotRecord.runtime;

        if (runtime && typeof runtime === "object") {
            const runtimeName = (runtime as { display_name?: unknown }).display_name;

            if (typeof runtimeName === "string") {
                return runtimeName.trim();
            }
        }

        const snapshotName = snapshotRecord.display_name;

        if (typeof snapshotName === "string") {
            return snapshotName.trim();
        }

        return "";
    }

    private getDisplayNameForEntity(entity: TEntity): string {
        return (entity.name || "").trim() || this.getSnapshotDisplayName(entity) || entity.entityId;
    }

    private getDescriptorForItem(item: TPreviewItem): string {
        return item.metadata.entityId;
    }

    private getDescriptorForEntity(entity: TEntity): string {
        return entity.entityId;
    }

    private getFilteredPreviewRows(): PreviewRow<TPreviewItem>[] {
        const query = this.previewSearch.trim().toLowerCase();

        if (!query) {
            return this.previewRows;
        }

        return this.previewRows.filter((row) => {
            const displayName = this.getDisplayNameForItem(row.item);
            const descriptor = this.getDescriptorForItem(row.item);

            return (
                row.item.metadata.entityId.toLowerCase().includes(query) ||
                displayName.toLowerCase().includes(query) ||
                descriptor.toLowerCase().includes(query)
            );
        });
    }

    private getFilteredCurrentEntities(): TEntity[] {
        const query = this.currentSearch.trim().toLowerCase();

        if (!query) {
            return this.currentEntities;
        }

        return this.currentEntities.filter((entity) => {
            const displayName = this.getDisplayNameForEntity(entity);
            const descriptor = this.getDescriptorForEntity(entity);

            return (
                entity.entityId.toLowerCase().includes(query) ||
                displayName.toLowerCase().includes(query) ||
                descriptor.toLowerCase().includes(query)
            );
        });
    }

    private openImportModal(): void {
        this.importModalOpen = true;
    }

    private closeImportModal(): void {
        this.importModalOpen = false;
    }

    private normalizeNameIdPolicy(value: string | undefined): SAMLNameIDPolicyEnum {
        const normalized = (value || "").trim().toLowerCase();
        const candidates = Object.values(SAMLNameIDPolicyEnum) as SAMLNameIDPolicyEnum[];
        const matched = candidates.find((candidate) => candidate.toLowerCase() === normalized);

        return matched || SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml11NameidFormatUnspecified;
    }

    private applyEditingState(entity: TEntity): void {
        this.editingEntity = entity;
        this.editEnabled = Boolean(entity.enabled);
        this.loadEditState(entity);
        this.editNameIdPolicy = this.normalizeNameIdPolicy(entity.nameIdPolicy);

        this.editVerificationKp = entity.verificationKp || undefined;
        this.editSigningKp = entity.signingKp || undefined;
        this.editEncryptionKp = entity.encryptionKp || undefined;
        this.editVerificationKpRing = entity.verificationKpRing || "";
        this.editSigningKpRing = entity.signingKpRing || "";
        this.editEncryptionKpRing = entity.encryptionKpRing || "";

        this.editVerificationKeyMode = entity.verificationKp
            ? "kp"
            : entity.verificationKpRing
              ? "ring"
              : "kp";

        this.editSigningKeyMode = entity.signingKp ? "kp" : entity.signingKpRing ? "ring" : "kp";

        this.editEncryptionKeyMode = entity.encryptionKp
            ? "kp"
            : entity.encryptionKpRing
              ? "ring"
              : "kp";

        this.editVerificationKpOverride = Boolean(entity.verificationKpOverride);
        this.editSigningKpOverride = Boolean(entity.signingKpOverride);
        this.editEncryptionKpOverride = Boolean(entity.encryptionKpOverride);
        this.editFreezeVerificationKp = Boolean(entity.freezeVerificationKp);
        this.editFreezeSigningKp = Boolean(entity.freezeSigningKp);
        this.editFreezeEncryptionKp = Boolean(entity.freezeEncryptionKp);
        this.editLocalOverrideSet = Boolean(entity.localOverrideSet);
    }

    /** Edit modal fields shared by every entity kind, ready to spread into `buildEditPatch()`. */
    protected buildCommonEditPatch(): SAMLFederatedCommonPatch {
        return {
            enabled: this.editEnabled,
            nameIdPolicy: this.editNameIdPolicy,
            verificationKp:
                this.editVerificationKpOverride && this.editVerificationKeyMode === "kp"
                    ? this.editVerificationKp || null
                    : null,
            signingKp:
                this.editSigningKpOverride && this.editSigningKeyMode === "kp"
                    ? this.editSigningKp || null
                    : null,
            encryptionKp:
                this.editEncryptionKpOverride && this.editEncryptionKeyMode === "kp"
                    ? this.editEncryptionKp || null
                    : null,
            verificationKpRing:
                this.editVerificationKpOverride && this.editVerificationKeyMode === "ring"
                    ? this.editVerificationKpRing.trim() || null
                    : null,
            signingKpRing:
                this.editSigningKpOverride && this.editSigningKeyMode === "ring"
                    ? this.editSigningKpRing.trim() || null
                    : null,
            encryptionKpRing:
                this.editEncryptionKpOverride && this.editEncryptionKeyMode === "ring"
                    ? this.editEncryptionKpRing.trim() || null
                    : null,
            verificationKpOverride: this.editVerificationKpOverride,
            signingKpOverride: this.editSigningKpOverride,
            encryptionKpOverride: this.editEncryptionKpOverride,
            freezeVerificationKp: this.editFreezeVerificationKp,
            freezeSigningKp: this.editFreezeSigningKp,
            freezeEncryptionKp: this.editFreezeEncryptionKp,
            localOverrideSet: this.editLocalOverrideSet,
        };
    }

    private async openEditModal(entity: TEntity): Promise<void> {
        if (!this.hasParentKey(this.parent) || !entity.uuid) {
            return;
        }

        this.openingEditUuid = entity.uuid;

        try {
            const fresh = await this.apiRetrieve(this.parent, entity.uuid);

            this.applyEditingState(fresh);
        } catch (error) {
            showMessage({
                level: MessageLevel.error,
                message: this.labels.loadSettingsFailed,
                description: String(error),
            });
        } finally {
            this.openingEditUuid = undefined;
        }
    }

    private closeEditModal(): void {
        this.editingEntity = undefined;
        this.editSaving = false;
        this.openingEditUuid = undefined;
    }

    private openBulkDeleteModal(): void {
        const selected = this.currentEntities.filter(
            (entity) => !!entity.uuid && this.selectedCurrentUuids.includes(entity.uuid),
        );

        if (selected.length < 1) {
            showMessage({
                level: MessageLevel.warning,
                message: this.labels.selectAtLeastOne,
            });

            return;
        }

        this.deletingEntities = selected;
    }

    private closeDeleteModal(): void {
        this.deletingEntities = [];
        this.deleteLoading = false;
    }

    private isCurrentRowSelected(entity: TEntity): boolean {
        if (!entity.uuid) {
            return false;
        }

        return this.selectedCurrentUuids.includes(entity.uuid);
    }

    private setCurrentRowSelected(entity: TEntity, selected: boolean): void {
        if (!entity.uuid) {
            return;
        }

        if (selected) {
            if (this.selectedCurrentUuids.includes(entity.uuid)) {
                return;
            }

            this.selectedCurrentUuids = [...this.selectedCurrentUuids, entity.uuid];

            return;
        }

        this.selectedCurrentUuids = this.selectedCurrentUuids.filter(
            (entryUuid) => entryUuid !== entity.uuid,
        );
    }

    private areAllCurrentRowsSelected(rows: TEntity[]): boolean {
        const rowUuids = rows
            .map((entity) => entity.uuid)
            .filter((entryUuid): entryUuid is string => Boolean(entryUuid));

        return (
            rowUuids.length > 0 &&
            rowUuids.every((entryUuid) => this.selectedCurrentUuids.includes(entryUuid))
        );
    }

    private setAllCurrentRowsSelected(rows: TEntity[], selected: boolean): void {
        const rowUuids = rows
            .map((entity) => entity.uuid)
            .filter((entryUuid): entryUuid is string => Boolean(entryUuid));

        if (selected) {
            this.selectedCurrentUuids = Array.from(
                new Set([...this.selectedCurrentUuids, ...rowUuids]),
            );

            return;
        }

        this.selectedCurrentUuids = this.selectedCurrentUuids.filter(
            (entryUuid) => !rowUuids.includes(entryUuid),
        );
    }

    private async previewFromFile(): Promise<void> {
        if (!this.hasParentKey(this.parent)) {
            return;
        }

        if (!this.fileRef) {
            showMessage({
                level: MessageLevel.warning,
                message: msg("Select metadata file first."),
            });

            return;
        }

        this.previewLoading = true;
        this.applyResult = undefined;

        try {
            const response = await this.apiPreview(this.parent, {
                inputMode: InputModeEnum.File,
                fileRef: this.fileRef,
                signingCertificate: this.signingCertificate,
            });

            const results = Array.isArray(response.results) ? response.results : [];

            this.previewRows = results.map((item) => ({
                item,
                selected: this.isChanged(item),
            }));

            showMessage({
                level: MessageLevel.info,
                message: msg("Preview loaded."),
            });
        } catch (error) {
            showMessage({
                level: MessageLevel.error,
                message: msg("Failed to preview metadata."),
                description: String(error),
            });
        } finally {
            this.previewLoading = false;
        }
    }

    private async applySelected(): Promise<void> {
        if (!this.hasParentKey(this.parent)) {
            return;
        }

        const selectedEntityIds = this.previewRows
            .filter((row) => row.selected)
            .map((row) => row.item.metadata.entityId);

        if (selectedEntityIds.length < 1) {
            showMessage({
                level: MessageLevel.warning,
                message: msg("Select at least one entity."),
            });

            return;
        }

        this.applyLoading = true;

        try {
            const response = await this.apiApply(this.parent, {
                inputMode: InputModeEnum.File,
                fileRef: this.fileRef,
                signingCertificate: this.signingCertificate,
                entityIds: selectedEntityIds,
                applyPolicy: this.applyPolicy,
                createMissingRings: this.createMissingRings,
            });

            this.applyResult = response;
            await this.fetchCurrentEntities();

            showMessage({
                level: MessageLevel.success,
                message: msg("Metadata apply completed."),
            });
        } catch (error) {
            showMessage({
                level: MessageLevel.error,
                message: msg("Failed to apply metadata."),
                description: String(error),
            });
        } finally {
            this.applyLoading = false;
        }
    }

    private async updateEntityEnabled(entity: TEntity, enabled: boolean): Promise<void> {
        if (!this.hasParentKey(this.parent) || !entity.uuid) {
            return;
        }

        this.updatingUuid = entity.uuid;

        try {
            await this.apiPartialUpdate(this.parent, entity.uuid, this.buildEnabledPatch(enabled));

            this.currentEntities = this.currentEntities.map((entry) =>
                entry.uuid === entity.uuid ? { ...entry, enabled } : entry,
            );
        } catch (error) {
            showMessage({
                level: MessageLevel.error,
                message: this.labels.updateFailed,
                description: String(error),
            });
        } finally {
            this.updatingUuid = undefined;
        }
    }

    private async saveEditModal(): Promise<void> {
        if (!this.hasParentKey(this.parent) || !this.editingEntity?.uuid) {
            return;
        }

        this.editSaving = true;
        const targetUUID = this.editingEntity.uuid;

        try {
            const updated = await this.apiPartialUpdate(
                this.parent,
                targetUUID,
                this.buildEditPatch(),
            );

            this.currentEntities = this.currentEntities.map((entry) =>
                entry.uuid === targetUUID ? updated : entry,
            );

            this.closeEditModal();

            showMessage({
                level: MessageLevel.success,
                message: this.labels.settingsUpdated,
            });
        } catch (error) {
            showMessage({
                level: MessageLevel.error,
                message: this.labels.updateSettingsFailed,
                description: String(error),
            });
        } finally {
            this.editSaving = false;
        }
    }

    /**
     * A federation keeps at least one entity, and the API refuses to delete the last one.
     * Deleting a selection that covers every entity is therefore not offered.
     */
    private get deletesEveryEntity(): boolean {
        const deleting = new Set(
            this.deletingEntities.map((entity) => entity.uuid).filter(Boolean),
        );

        return (
            deleting.size > 0 &&
            this.currentEntities.every((entity) => !entity.uuid || deleting.has(entity.uuid))
        );
    }

    private async deleteEntities(): Promise<void> {
        if (
            !this.hasParentKey(this.parent) ||
            this.deletingEntities.length < 1 ||
            this.deletesEveryEntity
        ) {
            return;
        }

        this.deleteLoading = true;
        const targets = this.deletingEntities.filter((entity) => Boolean(entity.uuid));

        if (targets.length < 1) {
            this.closeDeleteModal();

            return;
        }

        try {
            const parent = this.parent;

            const outcomes = await Promise.all(
                targets.map(async (entity) => {
                    try {
                        await this.apiDestroy(parent, entity.uuid);

                        return { ok: true as const, entity };
                    } catch (error) {
                        return { ok: false as const, entity, error };
                    }
                }),
            );

            const deletedUuids = outcomes
                .filter((outcome) => outcome.ok)
                .map((outcome) => outcome.entity.uuid)
                .filter((entryUuid): entryUuid is string => Boolean(entryUuid));

            const failed = outcomes.filter((outcome) => !outcome.ok);

            if (deletedUuids.length > 0) {
                this.currentEntities = this.currentEntities.filter(
                    (entry) => !entry.uuid || !deletedUuids.includes(entry.uuid),
                );

                this.selectedCurrentUuids = this.selectedCurrentUuids.filter(
                    (entryUuid) => !deletedUuids.includes(entryUuid),
                );
            }

            this.closeDeleteModal();

            if (failed.length === 0) {
                showMessage({
                    level: MessageLevel.success,
                    message:
                        deletedUuids.length === 1
                            ? this.labels.deletedOne
                            : this.labels.deletedMany,
                    description: String(deletedUuids.length),
                });
            } else {
                const failedLabels = failed.map((outcome) =>
                    this.getDisplayNameForEntity(outcome.entity),
                );

                showMessage({
                    level: MessageLevel.warning,
                    message: this.labels.someNotDeleted,
                    description: failedLabels.join(", "),
                });
            }
        } catch (error) {
            showMessage({
                level: MessageLevel.error,
                message: this.labels.deleteFailed,
                description: String(error),
            });
        } finally {
            this.deleteLoading = false;
        }
    }

    private renderDiffList(fields: string[] | undefined): TemplateResult {
        if (!fields || fields.length < 1) {
            return html`-`;
        }

        return html`<ul class="pf-c-list">
            ${fields.map((field) => html`<li><code>${field}</code></li>`)}
        </ul>`;
    }

    private renderDisplayCell(displayName: string, descriptor: string): TemplateResult {
        return html`
            <strong>${displayName}</strong>
            ${
                descriptor
                    ? html`
                          <div class="pf-u-color-200" style="font-size: 12px; line-height: 1.3;">
                              ${msg("Entity ID")}: ${descriptor}
                          </div>
                      `
                    : nothing
            }
        `;
    }

    private renderKeyRingPresence(entity: TEntity): TemplateResult {
        const tags: TemplateResult[] = [];

        if (entity.verificationKpRing) {
            tags.push(
                html`<span class="pf-c-label pf-m-blue"
                    ><span class="pf-c-label__content">${msg("Verification")}</span></span
                >`,
            );
        }

        if (entity.signingKpRing) {
            tags.push(
                html`<span class="pf-c-label pf-m-blue"
                    ><span class="pf-c-label__content">${msg("Signing")}</span></span
                >`,
            );
        }

        if (entity.encryptionKpRing) {
            tags.push(
                html`<span class="pf-c-label pf-m-blue"
                    ><span class="pf-c-label__content">${msg("Encryption")}</span></span
                >`,
            );
        }

        if (tags.length < 1) {
            return html`-`;
        }

        return html`<div class="pf-u-display-flex pf-u-flex-wrap pf-u-gap-xs">${tags}</div>`;
    }

    private renderPreviewTable(): TemplateResult {
        if (this.previewRows.length < 1) {
            return html`
                <p class="pf-u-color-200">
                    ${msg("No preview data yet. Select a file and run Preview.")}
                </p>
            `;
        }

        const rows = this.getFilteredPreviewRows();

        if (rows.length < 1) {
            return html`<p class="pf-u-color-200">
                ${msg("No entities match the current search.")}
            </p>`;
        }

        return html`
            <table class="pf-c-table pf-m-grid-md" role="grid" aria-label="Preview table">
                <thead>
                    <tr>
                        <th>
                            <input
                                type="checkbox"
                                .checked=${this.areAllPreviewRowsSelected()}
                                @change=${(event: Event) => {
                                    const target = event.currentTarget as HTMLInputElement;
                                    this.setAllPreviewRows(target.checked);
                                }}
                            />
                        </th>
                        <th>${msg("Display")}</th>
                        <th>${msg("State")}</th>
                        <th>${msg("Runtime diff")}</th>
                        <th>${msg("Certificate diff")}</th>
                    </tr>
                </thead>
                <tbody>
                    ${rows.map((row) => {
                        const idx = this.previewRows.indexOf(row);
                        const variant = this.compareStateVariant(row.item);
                        const hasRuntimeDeviated = row.item.compare.runtimeDeviated;
                        const hasCertDeviated = row.item.compare.certDeviated;
                        const displayName = this.getDisplayNameForItem(row.item);
                        const descriptor = this.getDescriptorForItem(row.item);

                        return html`
                            <tr>
                                <td>
                                    <input
                                        type="checkbox"
                                        .checked=${row.selected}
                                        @change=${(event: Event) => {
                                            const target = event.currentTarget as HTMLInputElement;

                                            this.previewRows = this.previewRows.map(
                                                (entry, entryIdx) => {
                                                    if (entryIdx !== idx) {
                                                        return entry;
                                                    }

                                                    return { ...entry, selected: target.checked };
                                                },
                                            );
                                        }}
                                    />
                                </td>
                                <td>${this.renderDisplayCell(displayName, descriptor)}</td>
                                <td>
                                    <span
                                        class="pf-c-label ${
                                            variant === "green"
                                                ? "pf-m-green"
                                                : variant === "blue"
                                                  ? "pf-m-blue"
                                                  : ""
                                        }"
                                    >
                                        <span class="pf-c-label__content"
                                            >${this.compareStateLabel(row.item)}</span
                                        >
                                    </span>
                                    ${
                                        hasRuntimeDeviated
                                            ? html`<span class="pf-c-label pf-m-orange pf-u-ml-sm"
                                                  ><span class="pf-c-label__content"
                                                      >${msg("Runtime deviated")}</span
                                                  ></span
                                              >`
                                            : nothing
                                    }
                                    ${
                                        hasCertDeviated
                                            ? html`<span class="pf-c-label pf-m-orange pf-u-ml-sm"
                                                  ><span class="pf-c-label__content"
                                                      >${msg("Certificate deviated")}</span
                                                  ></span
                                              >`
                                            : nothing
                                    }
                                </td>
                                <td>${this.renderDiffList(row.item.compare.runtimeDiffFields)}</td>
                                <td>${this.renderDiffList(row.item.compare.certDiffFields)}</td>
                            </tr>
                        `;
                    })}
                </tbody>
            </table>
        `;
    }

    private renderApplyResult(): TemplateResult {
        if (!this.applyResult) {
            return html``;
        }

        const results = Array.isArray(this.applyResult.results) ? this.applyResult.results : [];

        return html`
            <div class="pf-u-mt-md">
                <h4 class="pf-c-title pf-m-md">${msg("Last apply result")}</h4>
                <p>
                    ${msg("Created")}: <strong>${this.applyResult.summary.created}</strong>,
                    ${msg("Updated")}: <strong>${this.applyResult.summary.updated}</strong>,
                    ${msg("Skipped")}: <strong>${this.applyResult.summary.skipped}</strong>
                </p>
                <ul class="pf-c-list">
                    ${results.map((result) => {
                        return html`<li>
                            <strong>${result.entityId}</strong>: ${result.status}
                            ${result.reason ? html`(${result.reason})` : nothing}
                        </li>`;
                    })}
                </ul>
            </div>
        `;
    }

    private renderCurrentTable(): TemplateResult {
        const labels = this.labels;

        if (this.loadingCurrent) {
            return html`<p>${labels.loadingList}</p>`;
        }

        if (!Array.isArray(this.currentEntities) || this.currentEntities.length < 1) {
            return html`<p>${labels.emptyList}</p>`;
        }

        const rows = this.getFilteredCurrentEntities();

        if (rows.length < 1) {
            return html`<p class="pf-u-color-200">
                ${msg("No entities match the current search.")}
            </p>`;
        }

        return html`
            <table class="pf-c-table pf-m-grid-md" role="grid" aria-label=${this.tableAriaLabel}>
                <thead>
                    <tr>
                        <th>
                            <input
                                type="checkbox"
                                .checked=${this.areAllCurrentRowsSelected(rows)}
                                @change=${(event: Event) => {
                                    const target = event.currentTarget as HTMLInputElement;
                                    this.setAllCurrentRowsSelected(rows, target.checked);
                                }}
                            />
                        </th>
                        <th>${msg("Enabled")}</th>
                        <th>${msg("Display")}</th>
                        <th>${msg("Keys")}</th>
                        <th>${msg("Actions")}</th>
                    </tr>
                </thead>
                <tbody>
                    ${rows.map((entity) => {
                        const disabled = this.updatingUuid === entity.uuid;
                        const isEnabled = Boolean(entity.enabled);
                        const loadingSettings = this.openingEditUuid === entity.uuid;
                        const displayName = this.getDisplayNameForEntity(entity);
                        const descriptor = this.getDescriptorForEntity(entity);
                        const switchId = `${this.idPrefix}-enabled-${entity.uuid}`;

                        return html`
                            <tr>
                                <td>
                                    <input
                                        type="checkbox"
                                        .checked=${this.isCurrentRowSelected(entity)}
                                        @change=${(event: Event) => {
                                            const target = event.currentTarget as HTMLInputElement;
                                            this.setCurrentRowSelected(entity, target.checked);
                                        }}
                                    />
                                </td>
                                <td>
                                    <label class="pf-c-switch" for=${switchId}>
                                        <input
                                            class="pf-c-switch__input"
                                            type="checkbox"
                                            id=${switchId}
                                            ?checked=${isEnabled}
                                            ?disabled=${disabled}
                                            @change=${(event: Event) => {
                                                const target =
                                                    event.currentTarget as HTMLInputElement;

                                                this.updateEntityEnabled(entity, target.checked);
                                            }}
                                        />
                                        <span class="pf-c-switch__toggle"></span>
                                        <span class="pf-c-switch__label"
                                            >${isEnabled ? msg("Enabled") : msg("Disabled")}</span
                                        >
                                    </label>
                                </td>
                                <td>${this.renderDisplayCell(displayName, descriptor)}</td>
                                <td>${this.renderKeyRingPresence(entity)}</td>
                                <td>
                                    <div class="pf-u-display-flex pf-u-gap-sm">
                                        <button
                                            aria-label=${labels.editSettingsAriaLabel}
                                            class="pf-c-button pf-m-plain"
                                            type="button"
                                            ?disabled=${loadingSettings}
                                            @click=${() => this.openEditModal(entity)}
                                        >
                                            <pf-tooltip position="top" content=${msg("Edit")}>
                                                <i aria-hidden="true" class="fas fa-edit"></i>
                                            </pf-tooltip>
                                        </button>
                                    </div>
                                </td>
                            </tr>
                        `;
                    })}
                </tbody>
            </table>
        `;
    }

    private renderModal(
        title: string,
        body: TemplateResult,
        footer: TemplateResult,
        close: () => void,
        sizeClass = "pf-m-xl",
    ): TemplateResult {
        return html`<div class="pf-c-backdrop" role="presentation">
            <div class="pf-l-bullseye" role="presentation">
                <div
                    class="pf-c-modal-box ${sizeClass}"
                    role="dialog"
                    aria-modal="true"
                    aria-labelledby="modal-title"
                >
                    <button
                        @click=${close}
                        class="pf-c-button pf-m-plain"
                        type="button"
                        aria-label=${msg("Close dialog")}
                    >
                        <i class="fas fa-times" aria-hidden="true"></i>
                    </button>
                    <section class="pf-c-modal-box__header pf-c-page__main-section pf-m-light">
                        <h1 id="modal-title" class="pf-c-title pf-m-2xl">${title}</h1>
                    </section>
                    <section class="pf-c-modal-box__body pf-m-light">${body}</section>
                    <fieldset class="pf-c-modal-box__footer">
                        <legend class="sr-only">${msg("Form actions")}</legend>
                        ${footer}
                    </fieldset>
                </div>
            </div>
        </div>`;
    }

    private setEditCertificate(
        field: "verification" | "signing" | "encryption",
        event: Event,
    ): void {
        const value =
            (event as SearchSelectChangeEvent<CertificateKeyPair>).detail.value?.pk ?? undefined;

        if (field === "verification") {
            this.editVerificationKp = value;

            return;
        }

        if (field === "signing") {
            this.editSigningKp = value;

            return;
        }

        this.editEncryptionKp = value;
    }

    private renderEditRingControl(
        fieldName: "editVerificationKpRing" | "editSigningKpRing" | "editEncryptionKpRing",
        ringUuid: string,
        label: string,
        requireKey = false,
    ): TemplateResult {
        const hasRing = !!ringUuid;

        return html`<ak-form-element-horizontal label=${label} name=${fieldName}>
            <div class="pf-c-input-group" style="width: 100%;">
                ${
                    hasRing
                        ? html`<ak-forms-modal size=${PFSize.XLarge}>
                              <span slot="header">${msg("Manage key ring")}</span>
                              <span slot="submit">${msg("Save")}</span>
                              <ak-crypto-keyring-manager-form
                                  slot="form"
                                  ring-uuid=${ringUuid}
                                  ?require-key=${requireKey}
                              ></ak-crypto-keyring-manager-form>
                              <button
                                  slot="trigger"
                                  class="pf-c-button pf-m-secondary"
                                  type="button"
                              >
                                  ${msg("Manage")}
                              </button>
                          </ak-forms-modal>`
                        : html`<button class="pf-c-button pf-m-secondary" type="button" disabled>
                              ${msg("Not created")}
                          </button>`
                }
            </div>
            <p class="pf-c-form__helper-text">
                ${
                    hasRing
                        ? this.labels.ringBoundHelp
                        : msg("No ring is attached yet. Apply metadata to create.")
                }
            </p>
        </ak-form-element-horizontal>`;
    }

    private renderImportModal(): TemplateResult {
        if (!this.importModalOpen) {
            return html``;
        }

        const body = html`
            <div class="pf-c-form">
                <ak-file-search-input
                    name="fileRef"
                    label=${msg("Metadata file")}
                    .usage=${UsageEnum.SamlMetadata}
                    .value=${this.fileRef}
                    required
                    @ak-change=${this.onFileRefChange}
                ></ak-file-search-input>

                <ak-form-element-horizontal
                    name="signingCertificate"
                    label=${msg("Trust anchor certificate")}
                >
                    ${AKCertificateSearch({ name: "signingKp", noKey: true, onChange: (event) => this.onSigningCertificateInput(event) })}
                </ak-form-element-horizontal>

                <ak-form-element-horizontal name="applyPolicy" label=${msg("Apply policy")}>
                    <select
                        class="pf-c-form-control"
                        @change=${(event: Event) => {
                            const target = event.currentTarget as HTMLSelectElement;
                            this.applyPolicy = target.value as ApplyPolicyEnum;
                        }}
                    >
                        <option
                            value=${ApplyPolicyEnum.IfNotDeviated}
                            ?selected=${this.applyPolicy === ApplyPolicyEnum.IfNotDeviated}
                        >
                            ${msg("Apply if not deviated")}
                        </option>
                        <option
                            value=${ApplyPolicyEnum.Force}
                            ?selected=${this.applyPolicy === ApplyPolicyEnum.Force}
                        >
                            ${msg("Force apply")}
                        </option>
                    </select>
                </ak-form-element-horizontal>

                <ak-switch-input
                    label=${msg("Create missing key rings")}
                    .checked=${this.createMissingRings}
                    @change=${(event: Event) => {
                        const target = event.target as HTMLInputElement;
                        this.createMissingRings = target.checked;
                    }}
                ></ak-switch-input>

                <div class="pf-u-mt-md pf-u-display-flex pf-u-gap-md">
                    <ak-spinner-button
                        class="pf-m-secondary"
                        .disabled=${this.previewLoading || !this.fileRef}
                        .callAction=${async () => this.previewFromFile()}
                    >
                        ${msg("Preview")}
                    </ak-spinner-button>
                    <ak-spinner-button
                        class="pf-m-primary"
                        .disabled=${
                            this.applyLoading ||
                            this.previewRows.length < 1 ||
                            !this.hasSelectedPreviewRows()
                        }
                        .callAction=${async () => this.applySelected()}
                    >
                        ${msg("Apply selected")}
                    </ak-spinner-button>
                </div>
            </div>

            <div class="pf-u-mt-lg">
                <div class="pf-u-mb-sm">
                    <input
                        class="pf-c-form-control"
                        type="search"
                        placeholder=${msg("Search by DisplayName or Entity ID")}
                        .value=${this.previewSearch}
                        @input=${(event: Event) => {
                            const target = event.currentTarget as HTMLInputElement;
                            this.previewSearch = target.value;
                        }}
                    />
                </div>
                ${this.renderPreviewTable()} ${this.renderApplyResult()}
            </div>
        `;

        const footer = html`<button class="pf-c-button pf-m-plain" @click=${this.closeImportModal}>
            ${msg("Close")}
        </button>`;

        return this.renderModal(
            msg("Import and preview metadata"),
            body,
            footer,
            () => this.closeImportModal(),
            "pf-m-xl",
        );
    }

    private renderNameIdPolicyField(): TemplateResult {
        return html`<div class="pf-c-form__group">
            <label class="pf-c-form__label" for="edit-${this.idPrefix}-nameid-policy">
                <span class="pf-c-form__label-text">${msg("NameID policy")}</span>
            </label>
            <select
                id="edit-${this.idPrefix}-nameid-policy"
                class="pf-c-form-control"
                @change=${(event: Event) => {
                    const target = event.currentTarget as HTMLSelectElement;
                    this.editNameIdPolicy = this.normalizeNameIdPolicy(target.value);
                }}
            >
                <option
                    value=${SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml20NameidFormatPersistent}
                    ?selected=${
                        this.editNameIdPolicy ===
                        SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml20NameidFormatPersistent
                    }
                >
                    ${msg("Persistent")}
                </option>
                <option
                    value=${SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml11NameidFormatEmailAddress}
                    ?selected=${
                        this.editNameIdPolicy ===
                        SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml11NameidFormatEmailAddress
                    }
                >
                    ${msg("Email address")}
                </option>
                <option
                    value=${SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml20NameidFormatWindowsDomainQualifiedName}
                    ?selected=${
                        this.editNameIdPolicy ===
                        SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml20NameidFormatWindowsDomainQualifiedName
                    }
                >
                    ${msg("Windows")}
                </option>
                <option
                    value=${SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml11NameidFormatX509SubjectName}
                    ?selected=${
                        this.editNameIdPolicy ===
                        SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml11NameidFormatX509SubjectName
                    }
                >
                    ${msg("X509 Subject")}
                </option>
                <option
                    value=${SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml20NameidFormatTransient}
                    ?selected=${
                        this.editNameIdPolicy ===
                        SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml20NameidFormatTransient
                    }
                >
                    ${msg("Transient")}
                </option>
                <option
                    value=${SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml11NameidFormatUnspecified}
                    ?selected=${
                        this.editNameIdPolicy ===
                        SAMLNameIDPolicyEnum.UrnOasisNamesTcSaml11NameidFormatUnspecified
                    }
                >
                    ${msg("Unspecified")}
                </option>
            </select>
        </div>`;
    }

    private renderKeySettings(): TemplateResult {
        return html`<div class="pf-u-mb-md">
                <h4 class="pf-c-title pf-m-md">${msg("Key settings")}</h4>
            </div>
            <div class="pf-u-mb-sm">
                <strong>${msg("Verification keys")}</strong>
            </div>
            <ak-switch-input
                label=${msg("Verification key override")}
                .checked=${this.editVerificationKpOverride}
                help=${msg("Use local key; otherwise inherit from owner.")}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editVerificationKpOverride = target.checked;
                }}
            ></ak-switch-input>
            ${
                this.editVerificationKpOverride
                    ? html`<ak-radio-input
                              label=${msg("Verification key source")}
                              name="editVerificationKeyMode"
                              .options=${keyModeOptions}
                              .value=${this.editVerificationKeyMode}
                              help=${msg(
                                  "Choose a single certificate or a key ring for request/response verification.",
                              )}
                              @change=${(event: Event) => {
                                  const target = event.target as HTMLInputElement;
                                  this.editVerificationKeyMode = target.value as KeyMode;
                              }}
                          >
                          </ak-radio-input>
                          ${
                              this.editVerificationKeyMode === "kp"
                                  ? html`<ak-form-element-horizontal
                                        label=${msg("Verification certificate")}
                                        name="editVerificationKp"
                                    >
                                        ${AKCertificateSearch({ name: "verificationKp", value: this.editVerificationKp, noKey: true, onChange: (event) => this.setEditCertificate("verification", event) })}
                                    </ak-form-element-horizontal>`
                                  : this.renderEditRingControl(
                                        "editVerificationKpRing",
                                        this.editVerificationKpRing,
                                        msg("Verification key ring"),
                                    )
                          }
                          <ak-switch-input
                              label=${msg("Freeze verification key")}
                              .checked=${this.editFreezeVerificationKp}
                              help=${msg(
                                  "Prevent metadata import from updating verification key settings.",
                              )}
                              @change=${(event: Event) => {
                                  const target = event.target as HTMLInputElement;
                                  this.editFreezeVerificationKp = target.checked;
                              }}
                          ></ak-switch-input>`
                    : nothing
            }

            <div
                role="separator"
                style="border-top: 1px solid var(--pf-global--BorderColor--100); margin: 1rem 0;"
            ></div>
            <div class="pf-u-mb-sm">
                <strong>${msg("Signing keys")}</strong>
            </div>
            <ak-switch-input
                label=${msg("Signing key override")}
                .checked=${this.editSigningKpOverride}
                help=${msg("Use local key; otherwise inherit from owner.")}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editSigningKpOverride = target.checked;
                }}
            ></ak-switch-input>
            ${
                this.editSigningKpOverride
                    ? html`<ak-radio-input
                              label=${msg("Signing key source")}
                              name="editSigningKeyMode"
                              .options=${keyModeOptions}
                              .value=${this.editSigningKeyMode}
                              help=${msg("Choose a single keypair or a key ring for signing.")}
                              @change=${(event: Event) => {
                                  const target = event.target as HTMLInputElement;
                                  this.editSigningKeyMode = target.value as KeyMode;
                              }}
                          >
                          </ak-radio-input>
                          ${
                              this.editSigningKeyMode === "kp"
                                  ? html`<ak-form-element-horizontal
                                        label=${msg("Signing keypair")}
                                        name="editSigningKp"
                                    >
                                        ${AKCertificateSearch({ name: "signingKp", value: this.editSigningKp, onChange: (event) => this.setEditCertificate("signing", event) })}
                                    </ak-form-element-horizontal>`
                                  : this.renderEditRingControl(
                                        "editSigningKpRing",
                                        this.editSigningKpRing,
                                        msg("Signing key ring"),
                                        true,
                                    )
                          }
                          <ak-switch-input
                              label=${msg("Freeze signing key")}
                              .checked=${this.editFreezeSigningKp}
                              help=${msg("Prevent metadata import from updating signing key settings.")}
                              @change=${(event: Event) => {
                                  const target = event.target as HTMLInputElement;
                                  this.editFreezeSigningKp = target.checked;
                              }}
                          ></ak-switch-input>`
                    : nothing
            }

            <div
                role="separator"
                style="border-top: 1px solid var(--pf-global--BorderColor--100); margin: 1rem 0;"
            ></div>
            <div class="pf-u-mb-sm">
                <strong>${msg("Encryption keys")}</strong>
            </div>
            <ak-switch-input
                label=${msg("Encryption key override")}
                .checked=${this.editEncryptionKpOverride}
                help=${msg("Use local key; otherwise inherit from owner.")}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editEncryptionKpOverride = target.checked;
                }}
            ></ak-switch-input>
            ${
                this.editEncryptionKpOverride
                    ? html`<ak-radio-input
                              label=${msg("Encryption key source")}
                              name="editEncryptionKeyMode"
                              .options=${keyModeOptions}
                              .value=${this.editEncryptionKeyMode}
                              help=${msg("Choose a single certificate or a key ring for encryption.")}
                              @change=${(event: Event) => {
                                  const target = event.target as HTMLInputElement;
                                  this.editEncryptionKeyMode = target.value as KeyMode;
                              }}
                          >
                          </ak-radio-input>
                          ${
                              this.editEncryptionKeyMode === "kp"
                                  ? html`<ak-form-element-horizontal
                                        label=${this.labels.encryptionKpLabel}
                                        name="editEncryptionKp"
                                    >
                                        ${AKCertificateSearch({ name: "encryptionKp", value: this.editEncryptionKp, noKey: true, onChange: (event) => this.setEditCertificate("encryption", event) })}
                                    </ak-form-element-horizontal>`
                                  : this.renderEditRingControl(
                                        "editEncryptionKpRing",
                                        this.editEncryptionKpRing,
                                        msg("Encryption key ring"),
                                    )
                          }
                          <ak-switch-input
                              label=${msg("Freeze encryption key")}
                              .checked=${this.editFreezeEncryptionKp}
                              help=${msg(
                                  "Prevent metadata import from updating encryption key settings.",
                              )}
                              @change=${(event: Event) => {
                                  const target = event.target as HTMLInputElement;
                                  this.editFreezeEncryptionKp = target.checked;
                              }}
                          ></ak-switch-input>`
                    : nothing
            }`;
    }

    private renderEditModal(): TemplateResult {
        if (!this.editingEntity) {
            return html``;
        }

        const displayName = this.getDisplayNameForEntity(this.editingEntity);
        const entityId = this.editingEntity.entityId;

        const body = html`<form
            class="pf-c-form pf-m-horizontal"
            @submit=${(event: SubmitEvent) => {
                event.preventDefault();
                this.saveEditModal();
            }}
        >
            <div class="pf-u-mb-md">
                <h4 class="pf-c-title pf-m-md">${msg("Entity settings")}</h4>
            </div>
            <div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-${this.idPrefix}-name">
                    <span class="pf-c-form__label-text">${msg("Display name")}</span>
                </label>
                <input
                    id="edit-${this.idPrefix}-name"
                    class="pf-c-form-control"
                    type="text"
                    .value=${displayName}
                    readonly
                />
            </div>
            <div class="pf-c-form__group">
                <label class="pf-c-form__label" for="edit-${this.idPrefix}-entity-id">
                    <span class="pf-c-form__label-text">${msg("Entity ID")}</span>
                </label>
                <input
                    id="edit-${this.idPrefix}-entity-id"
                    class="pf-c-form-control"
                    type="text"
                    .value=${entityId}
                    readonly
                />
            </div>
            <ak-switch-input
                label=${msg("Enabled")}
                .checked=${this.editEnabled}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editEnabled = target.checked;
                }}
            ></ak-switch-input>

            <div
                role="separator"
                style="border-top: 1px solid var(--pf-global--BorderColor--100); margin: 1rem 0;"
            ></div>
            <div class="pf-u-mb-md">
                <h4 class="pf-c-title pf-m-md">${msg("Protocol settings")}</h4>
            </div>
            ${this.renderProtocolFields()} ${this.renderNameIdPolicyField()}
            <div
                role="separator"
                style="border-top: 1px solid var(--pf-global--BorderColor--100); margin: 1rem 0;"
            ></div>
            ${this.renderKeySettings()}

            <div
                role="separator"
                style="border-top: 1px solid var(--pf-global--BorderColor--100); margin: 1rem 0;"
            ></div>
            <div class="pf-u-mb-md">
                <h4 class="pf-c-title pf-m-md">${msg("Metadata controls")}</h4>
            </div>
            <ak-switch-input
                label=${msg("Local override set")}
                .checked=${this.editLocalOverrideSet}
                help=${msg(
                    "Mark this entity as locally managed. 'Apply if not deviated' will skip runtime updates.",
                )}
                @change=${(event: Event) => {
                    const target = event.target as HTMLInputElement;
                    this.editLocalOverrideSet = target.checked;
                }}
            ></ak-switch-input>
            ${this.renderExtraMetadataControls()}
        </form>`;

        const footer = html`
            <button class="pf-c-button pf-m-plain" @click=${this.closeEditModal}>
                ${msg("Cancel")}
            </button>
            <ak-spinner-button
                class="pf-m-primary"
                .disabled=${this.editSaving}
                .callAction=${async () => this.saveEditModal()}
            >
                ${msg("Save changes")}
            </ak-spinner-button>
        `;

        return this.renderModal(
            this.labels.editModalTitle,
            body,
            footer,
            () => this.closeEditModal(),
            "pf-m-lg",
        );
    }

    private renderDeleteModal(): TemplateResult {
        if (this.deletingEntities.length < 1) {
            return html``;
        }

        const labels = this.deletingEntities.map((entity) => this.getDisplayNameForEntity(entity));
        const previewLabels = labels.slice(0, 5);
        const extraCount = labels.length - previewLabels.length;
        const blocked = this.deletesEveryEntity;

        const body = html`${
                blocked
                    ? html`<div class="pf-c-alert pf-m-inline pf-m-warning pf-u-mb-md" role="alert">
                          <p class="pf-c-alert__title">${this.labels.deleteAllBlocked}</p>
                      </div>`
                    : html`<p>
                          ${
                              labels.length === 1
                                  ? this.labels.deleteConfirmOne
                                  : this.labels.deleteConfirmMany
                          }
                      </p>`
            }
            <ul class="pf-c-list">
                ${previewLabels.map((label) => html`<li><strong>${label}</strong></li>`)}
            </ul>
            ${extraCount > 0 ? html`<p>${msg("And more")}: ${extraCount}</p>` : nothing}`;

        const footer = html`
            <button class="pf-c-button pf-m-plain" @click=${this.closeDeleteModal}>
                ${msg("Cancel")}
            </button>
            <ak-spinner-button
                class="pf-m-danger"
                .disabled=${this.deleteLoading || blocked}
                .callAction=${async () => this.deleteEntities()}
            >
                ${msg("Delete")}
            </ak-spinner-button>
        `;

        return this.renderModal(
            this.labels.deleteModalTitle,
            body,
            footer,
            () => this.closeDeleteModal(),
            "pf-m-md",
        );
    }

    render(): TemplateResult {
        return html`
            <div class="pf-u-mb-lg">
                <button
                    class="pf-c-button pf-m-secondary"
                    type="button"
                    @click=${() => this.openImportModal()}
                >
                    ${msg("Import from metadata")}
                </button>
            </div>

            <div>
                <h3 class="pf-c-title pf-m-lg pf-u-mb-md">${this.labels.currentListTitle}</h3>
                <div class="pf-u-mb-md pf-u-display-flex pf-u-gap-sm">
                    <button
                        class="pf-c-button pf-m-danger"
                        type="button"
                        ?disabled=${this.selectedCurrentUuids.length < 1}
                        @click=${() => this.openBulkDeleteModal()}
                    >
                        ${msg("Delete selected")}
                    </button>
                </div>
                <div class="pf-u-mb-sm">
                    <input
                        class="pf-c-form-control"
                        type="search"
                        placeholder=${msg("Search by DisplayName or Entity ID")}
                        .value=${this.currentSearch}
                        @input=${(event: Event) => {
                            const target = event.currentTarget as HTMLInputElement;
                            this.currentSearch = target.value;
                        }}
                    />
                </div>
                ${this.renderCurrentTable()}
            </div>

            ${this.renderImportModal()} ${this.renderEditModal()} ${this.renderDeleteModal()}
        `;
    }
}
