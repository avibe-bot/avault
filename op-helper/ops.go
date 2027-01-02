package main

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	onepassword "github.com/1password/onepassword-sdk-go"
)

// What 1Password gives, in the little this program needs of it. The SDK stands behind this, so that
// the rules below can be tested without 1Password.

type vaultInfo struct {
	ID             string
	Title          string
	ContentVersion uint32
	ActiveItems    uint32
}

type entryInfo struct {
	ID       string
	Title    string
	Category string
	Websites []string
	Updated  time.Time
}

type fieldInfo struct {
	ID        string
	Title     string
	Section   string
	Type      string
	Value     string
	OTPCode   string // for a field of type Totp: the code 1Password's own code computed
	OTPFailed bool   // ... or that it could not
}

type itemInfo struct {
	entryInfo
	Version uint32
	Fields  []fieldInfo
}

type backend interface {
	Vaults(ctx context.Context) ([]vaultInfo, error)
	Overview(ctx context.Context, vaultID string) (vaultInfo, error)
	// MayWrite: whether 1Password says this token may change the vault; nil if it does not tell.
	MayWrite(ctx context.Context, vaultID string) *bool
	Entries(ctx context.Context, vaultID string) ([]entryInfo, error)
	Item(ctx context.Context, vaultID string, itemID string) (itemInfo, error)
}

// connector makes a client of 1Password from a token.
type connector func(ctx context.Context, token string) (backend, error)

const typeTotp = "Totp"

// Codes. PROTOCOL.md says what each means.
const (
	codeUnreachable  = "unreachable"
	codeLimit        = "limit"
	codeTokenRefused = "token_refused"
	codeRevoked      = "revoked"
	codeVaultGone    = "vault_gone"
	codeChooseVault  = "choose_vault"
	codeNotFound     = "not_found"
	codeTooLarge     = "too_large"
	codeFailed       = "failed"
)

// Answers. Every one begins with ok, id and requests; the server fills in id and requests.

type head struct {
	OK       bool   `json:"ok"`
	ID       uint64 `json:"id"`
	Requests int    `json:"requests"`
}

func (h *head) stamp(id uint64, requests int) { h.ID, h.Requests = id, requests }

type reply interface {
	stamp(id uint64, requests int)
}

type vaultName struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

type failure struct {
	head
	Code           string      `json:"code"`
	Statuses       []int       `json:"statuses,omitempty"`
	RetryAfterSecs *int        `json:"retry_after_secs,omitempty"`
	Vaults         []vaultName `json:"vaults,omitempty"`
}

type vaultAnswer struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	ContentVersion uint32 `json:"content_version"`
	ActiveItems    uint32 `json:"active_items"`
}

type openAnswer struct {
	head
	Protocol int         `json:"protocol"`
	MayWrite *bool       `json:"may_write"`
	Vault    vaultAnswer `json:"vault"`
}

type versionAnswer struct {
	head
	ContentVersion uint32 `json:"content_version"`
	ActiveItems    uint32 `json:"active_items"`
	Title          string `json:"title"`
}

type entryAnswer struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Category string   `json:"category"`
	Hosts    []string `json:"hosts"`
	Updated  string   `json:"updated"`
}

type listAnswer struct {
	head
	ContentVersion uint32        `json:"content_version"`
	Title          string        `json:"title"`
	Entries        []entryAnswer `json:"entries"`
}

type fieldAnswer struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Section string `json:"section,omitempty"`
	Type    string `json:"type"`
	Empty   bool   `json:"empty,omitempty"`
}

type itemBody struct {
	ID       string        `json:"id"`
	Title    string        `json:"title"`
	Category string        `json:"category"`
	Version  uint32        `json:"version"`
	Hosts    []string      `json:"hosts"`
	Updated  string        `json:"updated"`
	Fields   []fieldAnswer `json:"fields"`
}

type itemAnswer struct {
	head
	Item itemBody `json:"item"`
}

type valueAnswer struct {
	Field    string `json:"field"`
	Type     string `json:"type,omitempty"`
	Value    string `json:"value,omitempty"`
	Code     string `json:"code,omitempty"`
	Period   int    `json:"period,omitempty"`
	Missing  bool   `json:"missing,omitempty"`
	Empty    bool   `json:"empty,omitempty"`
	TooLarge bool   `json:"too_large,omitempty"`
	Failed   bool   `json:"failed,omitempty"`
}

type readAnswer struct {
	head
	ContentVersion uint32        `json:"content_version"`
	ItemVersion    uint32        `json:"item_version"`
	Values         []valueAnswer `json:"values"`
}

// helper is the state between requests: one client, bound to one vault after open.
type helper struct {
	way     *gate
	connect connector
	client  backend
	token   string // kept for the one question of diagnose: does this token still start a client?
	vault   string
}

// ends says whether the helper ends once this answer is written.
func ends(code string) bool {
	switch code {
	case codeChooseVault, codeTokenRefused, codeRevoked, codeVaultGone:
		return true
	}
	return false
}

func (h *helper) fail(code string) *failure {
	notes := h.way.read()
	answer := &failure{Code: code, Statuses: notes.statuses}
	if code == codeLimit && notes.retryAfter >= 0 {
		wait := notes.retryAfter
		answer.RetryAfterSecs = &wait
	}
	return answer
}

// call runs one call to 1Password and has the gate judge it by itself.
func call[T any](h *helper, run func() (T, error)) (T, error) {
	h.way.mark()
	return run()
}

// known names a failure that can be told without asking again: rules 1 and 2 of PROTOCOL.md.
func (h *helper) known(ctx context.Context, err error) string {
	notes := h.way.read()
	var rate *onepassword.RateLimitExceededError
	switch {
	case notes.blocked:
		return codeFailed
	case ctx.Err() != nil, notes.noAnswer, notes.serverError:
		return codeUnreachable
	case errors.As(err, &rate), notes.limited:
		return codeLimit
	}
	return ""
}

// diagnose is rule 4: a started client failed for a reason the gate cannot name. 1Password reports a
// revoked token to a running client as a plain error, so ask again from the start.
func (h *helper) diagnose(ctx context.Context, itemID string) string {
	fresh, err := call(h, func() (backend, error) { return h.connect(ctx, h.token) })
	if err != nil {
		if code := h.known(ctx, err); code != "" {
			return code
		}
		return codeRevoked
	}
	vaults, err := call(h, func() ([]vaultInfo, error) { return fresh.Vaults(ctx) })
	if err != nil {
		if code := h.known(ctx, err); code != "" {
			return code
		}
		return codeFailed
	}
	if !hasVault(vaults, h.vault) {
		return codeVaultGone
	}
	h.client = fresh
	if itemID != "" {
		entries, err := call(h, func() ([]entryInfo, error) { return fresh.Entries(ctx, h.vault) })
		if err != nil {
			if code := h.known(ctx, err); code != "" {
				return code
			}
			return codeFailed
		}
		if !hasEntry(entries, itemID) {
			return codeNotFound
		}
	}
	return codeFailed
}

// later names the failure of a request after open.
func (h *helper) later(ctx context.Context, err error, itemID string) *failure {
	if code := h.known(ctx, err); code != "" {
		return h.fail(code)
	}
	if itemID != "" {
		// The cheap question first: the same client lists the vault. If it can, the token and the vault
		// are well, and only the item is in question.
		entries, listErr := call(h, func() ([]entryInfo, error) { return h.client.Entries(ctx, h.vault) })
		if listErr == nil {
			if !hasEntry(entries, itemID) {
				return h.fail(codeNotFound)
			}
			return h.fail(codeFailed)
		}
		if code := h.known(ctx, listErr); code != "" {
			return h.fail(code)
		}
	}
	return h.fail(h.diagnose(ctx, itemID))
}

func hasVault(vaults []vaultInfo, id string) bool {
	for _, vault := range vaults {
		if vault.ID == id {
			return true
		}
	}
	return false
}

func hasEntry(entries []entryInfo, id string) bool {
	for _, entry := range entries {
		if entry.ID == id {
			return true
		}
	}
	return false
}

func tokenForm(token string) bool {
	if len(token) < 100 || len(token) > 8192 || token[:4] != "ops_" {
		return false
	}
	for _, char := range []byte(token[4:]) {
		letter := (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9')
		if !letter && char != '-' && char != '_' && char != '=' && char != '+' && char != '/' {
			return false
		}
	}
	return true
}

func (h *helper) open(ctx context.Context, token string, vaultID string) reply {
	if !tokenForm(token) {
		return h.fail(codeTokenRefused)
	}
	client, err := call(h, func() (backend, error) { return h.connect(ctx, token) })
	if err != nil {
		if code := h.known(ctx, err); code != "" {
			return h.fail(code)
		}
		return h.fail(codeTokenRefused)
	}
	vaults, err := call(h, func() ([]vaultInfo, error) { return client.Vaults(ctx) })
	if err != nil {
		if code := h.known(ctx, err); code != "" {
			return h.fail(code)
		}
		return h.fail(codeFailed)
	}
	var chosen *vaultInfo
	switch {
	case vaultID != "":
		for index := range vaults {
			if vaults[index].ID == vaultID {
				chosen = &vaults[index]
			}
		}
	case len(vaults) == 1:
		chosen = &vaults[0]
	case len(vaults) > 1:
		answer := h.fail(codeChooseVault)
		for _, vault := range vaults {
			if isID(vault.ID) {
				answer.Vaults = append(answer.Vaults, vaultName{ID: vault.ID, Title: cutTitle(vault.Title)})
			}
		}
		return answer
	}
	if chosen == nil || !isID(chosen.ID) {
		return h.fail(codeVaultGone)
	}
	h.client, h.token, h.vault = client, token, chosen.ID
	h.way.mark()
	mayWrite := client.MayWrite(ctx, chosen.ID)
	return &openAnswer{
		head:     head{OK: true},
		Protocol: protocolVersion,
		MayWrite: mayWrite,
		Vault: vaultAnswer{
			ID: chosen.ID, Title: cutTitle(chosen.Title),
			ContentVersion: chosen.ContentVersion, ActiveItems: chosen.ActiveItems,
		},
	}
}

func (h *helper) version(ctx context.Context) reply {
	vault, err := call(h, func() (vaultInfo, error) { return h.client.Overview(ctx, h.vault) })
	if err != nil {
		return h.later(ctx, err, "")
	}
	return &versionAnswer{
		head:           head{OK: true},
		ContentVersion: vault.ContentVersion, ActiveItems: vault.ActiveItems, Title: cutTitle(vault.Title),
	}
}

func stamp(when time.Time) string { return when.UTC().Format(time.RFC3339) }

func (h *helper) list(ctx context.Context) reply {
	// The version first: a list belongs to a version proven BEFORE it was read.
	vault, err := call(h, func() (vaultInfo, error) { return h.client.Overview(ctx, h.vault) })
	if err != nil {
		return h.later(ctx, err, "")
	}
	entries, err := call(h, func() ([]entryInfo, error) { return h.client.Entries(ctx, h.vault) })
	if err != nil {
		return h.later(ctx, err, "")
	}
	if len(entries) > maxEntries {
		return h.fail(codeTooLarge)
	}
	answer := &listAnswer{
		head:           head{OK: true},
		ContentVersion: vault.ContentVersion, Title: cutTitle(vault.Title),
		Entries: make([]entryAnswer, 0, len(entries)),
	}
	for _, entry := range entries {
		if !isID(entry.ID) {
			continue
		}
		answer.Entries = append(answer.Entries, entryAnswer{
			ID: entry.ID, Title: cutTitle(entry.Title), Category: entry.Category,
			Hosts: hostsOf(entry.Websites), Updated: stamp(entry.Updated),
		})
	}
	return answer
}

func (h *helper) item(ctx context.Context, itemID string) reply {
	item, err := call(h, func() (itemInfo, error) { return h.client.Item(ctx, h.vault, itemID) })
	if err != nil {
		return h.later(ctx, err, itemID)
	}
	if len(item.Fields) > maxFields {
		return h.fail(codeTooLarge)
	}
	body := itemBody{
		ID: itemID, Title: cutTitle(item.Title), Category: item.Category, Version: item.Version,
		Hosts: hostsOf(item.Websites), Updated: stamp(item.Updated),
		Fields: make([]fieldAnswer, 0, len(item.Fields)),
	}
	for _, field := range item.Fields {
		if !isFieldID(field.ID) {
			continue
		}
		body.Fields = append(body.Fields, fieldAnswer{
			ID: field.ID, Title: cutTitle(field.Title), Section: cutTitle(field.Section),
			Type: field.Type, Empty: field.Value == "",
		})
	}
	return &itemAnswer{head: head{OK: true}, Item: body}
}

func (h *helper) read(ctx context.Context, itemID string, fields []string) reply {
	// The version first: a value belongs to a version proven BEFORE it was read.
	vault, err := call(h, func() (vaultInfo, error) { return h.client.Overview(ctx, h.vault) })
	if err != nil {
		return h.later(ctx, err, "")
	}
	item, err := call(h, func() (itemInfo, error) { return h.client.Item(ctx, h.vault, itemID) })
	if err != nil {
		return h.later(ctx, err, itemID)
	}
	answer := &readAnswer{
		head:           head{OK: true},
		ContentVersion: vault.ContentVersion, ItemVersion: item.Version,
		Values: make([]valueAnswer, 0, len(fields)),
	}
	for _, id := range fields {
		answer.Values = append(answer.Values, valueOf(item, id))
	}
	return answer
}

func valueOf(item itemInfo, id string) valueAnswer {
	for _, field := range item.Fields {
		if field.ID != id {
			continue
		}
		value := valueAnswer{Field: id, Type: field.Type}
		switch {
		case field.Type == typeTotp:
			// Never the value: it is the seed. Only what 1Password's own code made of it.
			if field.OTPFailed || field.OTPCode == "" {
				value.Failed = true
			} else {
				value.Code, value.Period = field.OTPCode, totpPeriod(field.Value)
			}
		case field.Value == "":
			value.Empty = true
		case len(field.Value) > maxValueBytes:
			value.TooLarge = true
		default:
			value.Value = base64.StdEncoding.EncodeToString([]byte(field.Value))
		}
		return value
	}
	return valueAnswer{Field: id, Missing: true}
}
