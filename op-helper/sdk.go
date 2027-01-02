package main

import (
	"context"

	onepassword "github.com/1password/onepassword-sdk-go"
)

// The one place that touches 1Password's SDK. Everything read is read by vault id and item id, never
// by a reference text made from titles.

type sdkBackend struct {
	client *onepassword.Client
}

func sdkConnect(ctx context.Context, token string) (backend, error) {
	client, err := onepassword.NewClient(ctx,
		onepassword.WithServiceAccountToken(token),
		onepassword.WithIntegrationInfo(integrationName, integrationVersion),
	)
	if err != nil {
		return nil, err
	}
	return &sdkBackend{client: client}, nil
}

func vaultOf(vault onepassword.VaultOverview) vaultInfo {
	return vaultInfo{ID: vault.ID, Title: vault.Title, ContentVersion: vault.ContentVersion, ActiveItems: vault.ActiveItemCount}
}

func (b *sdkBackend) Vaults(ctx context.Context) ([]vaultInfo, error) {
	vaults, err := b.client.Vaults().List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]vaultInfo, 0, len(vaults))
	for _, vault := range vaults {
		out = append(out, vaultOf(vault))
	}
	return out, nil
}

func (b *sdkBackend) Overview(ctx context.Context, vaultID string) (vaultInfo, error) {
	vault, err := b.client.Vaults().GetOverview(ctx, vaultID)
	if err != nil {
		return vaultInfo{}, err
	}
	return vaultOf(vault), nil
}

// MayWrite answers nil: the SDK (v0.5.0) can name the accessors of a vault and what each may do, but
// not which of them this token is. Nothing is guessed from that, and nothing is tried out.
func (b *sdkBackend) MayWrite(ctx context.Context, vaultID string) *bool {
	return nil
}

func websitesOf(websites []onepassword.Website) []string {
	out := make([]string, 0, len(websites))
	for _, website := range websites {
		out = append(out, website.URL)
	}
	return out
}

func (b *sdkBackend) Entries(ctx context.Context, vaultID string) ([]entryInfo, error) {
	items, err := b.client.Items().List(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	out := make([]entryInfo, 0, len(items))
	for _, item := range items {
		if item.State != onepassword.ItemStateActive || item.VaultID != vaultID {
			continue
		}
		out = append(out, entryInfo{
			ID: item.ID, Title: item.Title, Category: string(item.Category),
			Websites: websitesOf(item.Websites), Updated: item.UpdatedAt,
		})
	}
	return out, nil
}

func (b *sdkBackend) Item(ctx context.Context, vaultID string, itemID string) (itemInfo, error) {
	item, err := b.client.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		return itemInfo{}, err
	}
	sections := map[string]string{}
	for _, section := range item.Sections {
		sections[section.ID] = section.Title
	}
	out := itemInfo{
		entryInfo: entryInfo{
			ID: item.ID, Title: item.Title, Category: string(item.Category),
			Websites: websitesOf(item.Websites), Updated: item.UpdatedAt,
		},
		Version: item.Version,
		Fields:  make([]fieldInfo, 0, len(item.Fields)),
	}
	for _, field := range item.Fields {
		info := fieldInfo{ID: field.ID, Title: field.Title, Type: string(field.FieldType), Value: field.Value}
		if field.SectionID != nil {
			info.Section = sections[*field.SectionID]
		}
		if field.FieldType == onepassword.ItemFieldTypeTOTP {
			info.OTPFailed = true
			if field.Details != nil {
				if otp := field.Details.OTP(); otp != nil && otp.Code != nil && *otp.Code != "" {
					info.OTPCode, info.OTPFailed = *otp.Code, false
				}
			}
		}
		out.Fields = append(out.Fields, info)
	}
	return out, nil
}
