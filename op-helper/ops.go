package main

import (
	"context"
	"encoding/base64"
	"errors"
	"sort"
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
	// Vaults lists every vault the token opens, each with its content version, in one call.
	Vaults(ctx context.Context) ([]vaultInfo, error)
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
	codeNotFound     = "not_found"
	codeTooLarge     = "too_large"
	codeTooMany      = "too_many_vaults"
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

type failure struct {
	head
	Code           string `json:"code"`
	Statuses       []int  `json:"statuses,omitempty"`
	RetryAfterSecs *int   `json:"retry_after_secs,omitempty"`
	// last: the helper has nothing left to read and ends once this answer is written.
	last bool
}

// ends says whether the helper ends once this answer is written.
func (f *failure) ends() bool {
	return f.last || f.Code == codeTokenRefused || f.Code == codeRevoked
}

type vaultAnswer struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	ContentVersion uint32 `json:"content_version"`
	ActiveItems    uint32 `json:"active_items"`
}

type openAnswer struct {
	head
	Proof    bool          `json:"proof"`
	Protocol int           `json:"protocol"`
	MayWrite *bool         `json:"may_write"` // null in protocol 1: the SDK does not tell
	Vaults   []vaultAnswer `json:"vaults"`
}

type versionAnswer struct {
	head
	Proof  bool          `json:"proof"`
	Vaults []vaultAnswer `json:"vaults"`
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
	Proof          bool          `json:"proof"`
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
	Proof          bool     `json:"proof"`
	ContentVersion uint32   `json:"content_version"`
	Item           itemBody `json:"item"`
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
	Proof          bool          `json:"proof"`
	ContentVersion uint32        `json:"content_version"`
	ItemVersion    uint32        `json:"item_version"`
	Values         []valueAnswer `json:"values"`
}

// activeList is the ids of one vault's ACTIVE entries, and the content version read before they
// were listed.
type activeList struct {
	version uint32
	ids     map[string]bool
}

// helper is the state between requests: one client, bound at open to a set of vaults.
type helper struct {
	way     *gate
	connect connector
	client  backend
	token   string // kept for the one question of diagnose: does this token still start a client?
	// bound: the vaults this helper may read, fixed at open. No later request reaches another,
	// whatever else the token opens by then.
	bound map[string]bool
	// active, by vault. 1Password hands out an entry by its id; whether it still does so once the
	// entry is archived is its habit, not a promise. So nothing is read by an id that the list of
	// the vault's present version lacks.
	active map[string]activeList
	// seen: the highest content version this helper knows of each vault. A number only ever goes up:
	// one that avault hands over is taken only if it is not below this.
	seen map[string]uint32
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

// failLast is a failure after which the helper has nothing left to do.
func (h *helper) failLast(code string) *failure {
	answer := h.fail(code)
	answer.last = true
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

// present reads, in ONE call, every vault the token opens now and keeps those this helper is bound
// to. It is the proof: each of them comes with its content version, all of one moment.
func (h *helper) present(ctx context.Context, client backend) (map[string]vaultInfo, error) {
	vaults, err := call(h, func() ([]vaultInfo, error) { return client.Vaults(ctx) })
	if err != nil {
		return nil, err
	}
	present := make(map[string]vaultInfo, len(h.bound))
	for _, vault := range vaults {
		if h.bound[vault.ID] {
			present[vault.ID] = vault
			if vault.ContentVersion > h.seen[vault.ID] {
				h.seen[vault.ID] = vault.ContentVersion
			}
		}
	}
	for id := range h.active {
		if _, still := present[id]; !still {
			delete(h.active, id)
		}
	}
	return present, nil
}

// gone answers for a vault the token does not open now. It is about that one vault: the helper
// goes on for the others, and ends only when none of its vaults is left.
func (h *helper) gone(present map[string]vaultInfo) *failure {
	answer := h.fail(codeVaultGone)
	answer.last = len(present) == 0
	return answer
}

// diagnose is rule 4: a started client failed for a reason the gate cannot name. 1Password reports a
// revoked token to a running client as a plain error, so ask again from the start.
func (h *helper) diagnose(ctx context.Context, vaultID string, itemID string) *failure {
	fresh, err := call(h, func() (backend, error) { return h.connect(ctx, h.token) })
	if err != nil {
		if code := h.known(ctx, err); code != "" {
			return h.fail(code)
		}
		return h.fail(codeRevoked)
	}
	present, err := h.present(ctx, fresh)
	if err != nil {
		if code := h.known(ctx, err); code != "" {
			return h.fail(code)
		}
		return h.fail(codeFailed)
	}
	if len(present) == 0 {
		return h.gone(present)
	}
	h.client, h.active = fresh, map[string]activeList{}
	if vaultID == "" {
		return h.fail(codeFailed)
	}
	if _, has := present[vaultID]; !has {
		return h.gone(present)
	}
	if itemID != "" {
		entries, err := call(h, func() ([]entryInfo, error) { return fresh.Entries(ctx, vaultID) })
		if err != nil {
			if code := h.known(ctx, err); code != "" {
				return h.fail(code)
			}
			return h.fail(codeFailed)
		}
		if !hasEntry(entries, itemID) {
			return h.fail(codeNotFound)
		}
	}
	return h.fail(codeFailed)
}

// later names the failure of a request after open.
func (h *helper) later(ctx context.Context, err error, vaultID string, itemID string) *failure {
	if code := h.known(ctx, err); code != "" {
		return h.fail(code)
	}
	if itemID != "" {
		// The cheap question first: the same client lists the vault. If it can, the token and the vault
		// are well, and only the item is in question.
		entries, listErr := call(h, func() ([]entryInfo, error) { return h.client.Entries(ctx, vaultID) })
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
	return h.diagnose(ctx, vaultID, itemID)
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

// vaultListForm says whether a list of vault ids has the one form a set may have: 1 to maxVaults
// ids, strictly ascending. A wrong order or a double is refused, never put right.
func vaultListForm(vaults []string) bool {
	if len(vaults) == 0 || len(vaults) > maxVaults {
		return false
	}
	for index, id := range vaults {
		if !isID(id) || (index > 0 && vaults[index-1] >= id) {
			return false
		}
	}
	return true
}

func vaultAnswerOf(vault vaultInfo) vaultAnswer {
	return vaultAnswer{
		ID: vault.ID, Title: cut(vault.Title, maxVaultTitleBytes),
		ContentVersion: vault.ContentVersion, ActiveItems: vault.ActiveItems,
	}
}

// vaultAnswers gives the present vaults in the order of their ids.
func vaultAnswers(present map[string]vaultInfo) []vaultAnswer {
	answers := make([]vaultAnswer, 0, len(present))
	for _, vault := range present {
		answers = append(answers, vaultAnswerOf(vault))
	}
	sort.Slice(answers, func(a, b int) bool { return answers[a].ID < answers[b].ID })
	return answers
}

// open starts the client and binds the helper: to the vaults named, which come out of avault's
// sealed envelope, or, when none is named, to every vault the token opens at this moment.
func (h *helper) open(ctx context.Context, token string, vaults []string) reply {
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
	opened, err := call(h, func() ([]vaultInfo, error) { return client.Vaults(ctx) })
	if err != nil {
		if code := h.known(ctx, err); code != "" {
			return h.fail(code)
		}
		return h.fail(codeFailed)
	}
	bound := map[string]bool{}
	if vaults != nil {
		for _, id := range vaults {
			bound[id] = true
		}
	} else {
		for _, vault := range opened {
			if isID(vault.ID) {
				bound[vault.ID] = true
			}
		}
		if len(bound) > maxVaults {
			return h.failLast(codeTooMany)
		}
	}
	present := map[string]vaultInfo{}
	for _, vault := range opened {
		if bound[vault.ID] {
			present[vault.ID] = vault
		}
	}
	if len(present) == 0 {
		return h.failLast(codeVaultGone)
	}
	h.client, h.token, h.bound, h.active = client, token, bound, map[string]activeList{}
	h.seen = make(map[string]uint32, len(present))
	for id, vault := range present {
		h.seen[id] = vault.ContentVersion
	}
	return &openAnswer{head: head{OK: true}, Proof: true, Protocol: protocolVersion, Vaults: vaultAnswers(present)}
}

func (h *helper) version(ctx context.Context) reply {
	present, err := h.present(ctx, h.client)
	if err != nil {
		return h.later(ctx, err, "", "")
	}
	if len(present) == 0 {
		return h.gone(present)
	}
	return &versionAnswer{head: head{OK: true}, Proof: true, Vaults: vaultAnswers(present)}
}

func stamp(when time.Time) string { return when.UTC().Format(time.RFC3339) }

// remember keeps the ids of a vault's list, which was read after the version was.
func (h *helper) remember(vaultID string, version uint32, entries []entryInfo) {
	ids := make(map[string]bool, len(entries))
	for _, entry := range entries {
		ids[entry.ID] = true
	}
	h.active[vaultID] = activeList{version: version, ids: ids}
}

// listed says whether an entry is among the active ones of the vault's version just read. It lists
// the vault only when that version is not the one the remembered list belongs to.
func (h *helper) listed(ctx context.Context, vault vaultInfo, itemID string) (bool, *failure) {
	if known, has := h.active[vault.ID]; !has || known.version != vault.ContentVersion {
		entries, err := call(h, func() ([]entryInfo, error) { return h.client.Entries(ctx, vault.ID) })
		if err != nil {
			return false, h.later(ctx, err, vault.ID, "")
		}
		h.remember(vault.ID, vault.ContentVersion, entries)
	}
	return h.active[vault.ID].ids[itemID], nil
}

// vaultNow gives the version a reading request stands under: what is read belongs to a version
// proven BEFORE it was read. Either avault hands over the number it holds as proven, and then
// 1Password is not asked (the answer is no proof: it only repeats what avault believes). Or the
// helper reads the versions itself, first, and that is a proof. A handed number below one this
// helper has seen is not taken: the helper reads for itself.
func (h *helper) vaultNow(ctx context.Context, vaultID string, proven *uint32) (vault vaultInfo, proof bool, failed *failure) {
	if proven != nil && *proven >= h.seen[vaultID] {
		h.seen[vaultID] = *proven
		return vaultInfo{ID: vaultID, ContentVersion: *proven}, false, nil
	}
	present, err := h.present(ctx, h.client)
	if err != nil {
		return vaultInfo{}, false, h.later(ctx, err, "", "")
	}
	vault, has := present[vaultID]
	if !has {
		return vaultInfo{}, false, h.gone(present)
	}
	return vault, true, nil
}

func (h *helper) list(ctx context.Context, vaultID string) reply {
	vault, _, failed := h.vaultNow(ctx, vaultID, nil)
	if failed != nil {
		return failed
	}
	entries, err := call(h, func() ([]entryInfo, error) { return h.client.Entries(ctx, vaultID) })
	if err != nil {
		return h.later(ctx, err, vaultID, "")
	}
	h.remember(vaultID, vault.ContentVersion, entries)
	if len(entries) > maxEntries {
		return h.fail(codeTooLarge)
	}
	answer := &listAnswer{
		head: head{OK: true}, Proof: true,
		ContentVersion: vault.ContentVersion, Title: cut(vault.Title, maxVaultTitleBytes),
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

// activeItem reads one item, and only if it is among the vault's active entries. It says under
// which version, and whether that version is a proof (read from 1Password for this request).
func (h *helper) activeItem(ctx context.Context, vaultID string, itemID string, proven *uint32) (vaultInfo, bool, itemInfo, *failure) {
	vault, proof, failed := h.vaultNow(ctx, vaultID, proven)
	if failed != nil {
		return vaultInfo{}, false, itemInfo{}, failed
	}
	if listed, failed := h.listed(ctx, vault, itemID); failed != nil {
		return vaultInfo{}, false, itemInfo{}, failed
	} else if !listed {
		return vaultInfo{}, false, itemInfo{}, h.fail(codeNotFound)
	}
	item, err := call(h, func() (itemInfo, error) { return h.client.Item(ctx, vaultID, itemID) })
	if err != nil {
		return vaultInfo{}, false, itemInfo{}, h.later(ctx, err, vaultID, itemID)
	}
	return vault, proof, item, nil
}

func (h *helper) item(ctx context.Context, vaultID string, itemID string, proven *uint32) reply {
	vault, proof, item, failed := h.activeItem(ctx, vaultID, itemID, proven)
	if failed != nil {
		return failed
	}
	if len(item.Fields) > maxFields {
		return h.fail(codeTooLarge)
	}
	doubled := doubledFields(item)
	body := itemBody{
		ID: itemID, Title: cutTitle(item.Title), Category: item.Category, Version: item.Version,
		Hosts: hostsOf(item.Websites), Updated: stamp(item.Updated),
		Fields: make([]fieldAnswer, 0, len(item.Fields)),
	}
	for _, field := range item.Fields {
		if !isFieldID(field.ID) || doubled[field.ID] {
			continue
		}
		body.Fields = append(body.Fields, fieldAnswer{
			ID: field.ID, Title: cutTitle(field.Title), Section: cutTitle(field.Section),
			Type: field.Type, Empty: field.Value == "",
		})
	}
	return &itemAnswer{head: head{OK: true}, Proof: proof, ContentVersion: vault.ContentVersion, Item: body}
}

func (h *helper) read(ctx context.Context, vaultID string, itemID string, fields []string, proven *uint32) reply {
	vault, proof, item, failed := h.activeItem(ctx, vaultID, itemID, proven)
	if failed != nil {
		return failed
	}
	answer := &readAnswer{
		head: head{OK: true}, Proof: proof,
		ContentVersion: vault.ContentVersion, ItemVersion: item.Version,
		Values: make([]valueAnswer, 0, len(fields)),
	}
	doubled := doubledFields(item)
	for _, id := range fields {
		if doubled[id] {
			// Two fields of one id: which is meant cannot be told, and the wrong one must not go out.
			answer.Values = append(answer.Values, valueAnswer{Field: id, Failed: true})
			continue
		}
		answer.Values = append(answer.Values, valueOf(item, id))
	}
	return answer
}

// doubledFields names the field ids an item carries more than once.
func doubledFields(item itemInfo) map[string]bool {
	seen, doubled := map[string]bool{}, map[string]bool{}
	for _, field := range item.Fields {
		if seen[field.ID] {
			doubled[field.ID] = true
		}
		seen[field.ID] = true
	}
	return doubled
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
