package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/kernel"
)

// PlaybookStore persists verified episodic runbooks with SQLite FTS5 lexical
// indexing over title/tags and AES-256-GCM encrypted resolutions isolated by
// (tenant_id, vertical_id).
type PlaybookStore struct {
	db     *DB
	cipher *FieldCipher
	redact TextRedactor
	clock  func() time.Time
}

// NewPlaybookStore constructs PlaybookStore over db, cipher, and optional redactor.
func NewPlaybookStore(db *DB, cipher *FieldCipher, redact TextRedactor, clock func() time.Time) (*PlaybookStore, error) {
	if db == nil || cipher == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewPlaybookStore", "db and field cipher are required")
	}
	if clock == nil {
		clock = time.Now
	}
	return &PlaybookStore{db: db, cipher: cipher, redact: redact, clock: clock}, nil
}

// SavePlaybook encrypts resolution with AAD "tenant_id|vertical_id|playbook|playbook_id",
// inserts into playbooks and playbooks_fts inside one BEGIN IMMEDIATE transaction.
func (ps *PlaybookStore) SavePlaybook(ctx context.Context, actor kernel.Principal, in kernel.SavePlaybookInput) (kernel.Playbook, error) {
	actor.Normalize()
	if err := actor.Validate(); err != nil {
		return kernel.Playbook{}, err
	}
	if actor.Role != kernel.RoleOperator && actor.Role != kernel.RoleSecurityAdmin {
		return kernel.Playbook{}, kernel.WrapError(kernel.ErrPermissionDenied, "PlaybookStore.SavePlaybook", "role "+string(actor.Role)+" cannot save playbooks")
	}

	tID := kernel.NormalizeTenantID(in.TenantID)
	if in.TenantID == "" {
		tID = actor.TenantID
	}
	vID := strings.TrimSpace(in.VerticalID)
	if vID == "" {
		vID = actor.VerticalID
	}
	if tID != actor.TenantID || vID != actor.VerticalID {
		return kernel.Playbook{}, kernel.WrapError(kernel.ErrPermissionDenied, "PlaybookStore.SavePlaybook", "cross-tenant or cross-vertical playbook creation denied")
	}

	title := strings.TrimSpace(in.Title)
	resolution := strings.TrimSpace(in.Resolution)
	if title == "" || resolution == "" {
		return kernel.Playbook{}, kernel.WrapError(kernel.ErrInvalidInput, "PlaybookStore.SavePlaybook", "title and resolution are required")
	}
	if ps.redact != nil {
		title = ps.redact(title)
		resolution = ps.redact(resolution)
	}

	cleanTags := make([]string, 0, len(in.Tags))
	for _, tg := range in.Tags {
		if tr := strings.TrimSpace(tg); tr != "" {
			if ps.redact != nil {
				tr = ps.redact(tr)
			}
			cleanTags = append(cleanTags, tr)
		}
	}
	tagsJoined := strings.Join(cleanTags, " ")

	id, err := uuid.NewV7()
	if err != nil {
		return kernel.Playbook{}, kernel.WrapError(kernel.ErrCryptoFailure, "PlaybookStore.SavePlaybook", "failed generating UUIDv7")
	}
	pbID := id.String()
	now := ps.clock().UTC()
	nowStr := now.Format(time.RFC3339Nano)

	aad := buildPlaybookAAD(tID, vID, pbID)
	ct, keyVer, err := ps.cipher.EncryptWithAAD(aad, []byte(resolution))
	if err != nil {
		return kernel.Playbook{}, err
	}

	err = ps.db.WriteTx(ctx, func(tx *sql.Tx) error {
		const insPB = `
INSERT INTO playbooks (
	playbook_id, tenant_id, vertical_id, source_session_id, title, tags,
	key_version, resolution_ciphertext, verified_by, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
		if _, err := tx.ExecContext(ctx, insPB,
			pbID, tID, vID, strings.TrimSpace(in.SourceSessionID), title, tagsJoined,
			keyVer, ct, actor.ID, nowStr,
		); err != nil {
			return fmt.Errorf("insert playbook: %w", err)
		}
		const insFTS = `
INSERT INTO playbooks_fts (playbook_id, tenant_id, vertical_id, title, tags)
VALUES (?, ?, ?, ?, ?)`
		if _, err := tx.ExecContext(ctx, insFTS, pbID, tID, vID, title, tagsJoined); err != nil {
			return fmt.Errorf("index playbook in fts5: %w", err)
		}
		return nil
	})
	if err != nil {
		return kernel.Playbook{}, err
	}

	return kernel.Playbook{
		PlaybookID:      pbID,
		TenantID:        tID,
		VerticalID:      vID,
		SourceSessionID: strings.TrimSpace(in.SourceSessionID),
		Title:           title,
		Tags:            cleanTags,
		Resolution:      resolution,
		VerifiedBy:      actor.ID,
		CreatedAt:       now,
	}, nil
}

// SearchPlaybooks performs offline BM25-ranked FTS5 lexical search strictly
// isolated to (tenantID, verticalID) and decrypts the top matching runbooks.
func (ps *PlaybookStore) SearchPlaybooks(ctx context.Context, tenantID, verticalID, query string, limit int) ([]kernel.Playbook, error) {
	tID := kernel.NormalizeTenantID(tenantID)
	vID := strings.TrimSpace(verticalID)
	if err := kernel.ValidateTenantID(tID); err != nil {
		return nil, err
	}
	if err := kernel.ValidateVerticalID(vID); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 3
	}
	if limit > 10 {
		limit = 10
	}

	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(query) == "" {
		rows, err = ps.db.SQL().QueryContext(ctx, `
SELECT playbook_id, source_session_id, title, tags, key_version,
       resolution_ciphertext, verified_by, created_at
FROM playbooks
WHERE tenant_id = ? AND vertical_id = ?
ORDER BY created_at DESC
LIMIT ?`, tID, vID, limit)
	} else {
		ftsExpr := buildSafeFTS5Query(query)
		if ftsExpr == "" {
			return nil, nil
		}
		rows, err = ps.db.SQL().QueryContext(ctx, `
SELECT p.playbook_id, p.source_session_id, p.title, p.tags, p.key_version,
       p.resolution_ciphertext, p.verified_by, p.created_at
FROM playbooks_fts f
INNER JOIN playbooks p ON p.playbook_id = f.playbook_id
WHERE playbooks_fts MATCH ? AND p.tenant_id = ? AND p.vertical_id = ?
ORDER BY bm25(playbooks_fts) ASC, p.created_at DESC
LIMIT ?`, ftsExpr, tID, vID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("fts5 search playbooks: %w", err)
	}
	defer rows.Close()

	var out []kernel.Playbook
	for rows.Next() {
		var (
			pb       kernel.Playbook
			tagsRaw  string
			keyVer   uint32
			ct       []byte
			createdS string
		)
		if err := rows.Scan(&pb.PlaybookID, &pb.SourceSessionID, &pb.Title, &tagsRaw, &keyVer, &ct, &pb.VerifiedBy, &createdS); err != nil {
			return nil, fmt.Errorf("scan playbook: %w", err)
		}
		plain, decErr := ps.cipher.DecryptWithAAD(buildPlaybookAAD(tID, vID, pb.PlaybookID), keyVer, ct)
		if decErr != nil {
			return nil, decErr
		}
		pb.TenantID = tID
		pb.VerticalID = vID
		pb.Tags = strings.Fields(tagsRaw)
		pb.Resolution = string(plain)
		pb.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdS)
		out = append(out, pb)
	}
	return out, rows.Err()
}

// buildSafeFTS5Query extracts clean alphanumeric tokens from arbitrary natural
// language text and joins them with OR, neutralizing FTS5 syntax injection.
func buildSafeFTS5Query(raw string) string {
	seen := make(map[string]struct{})
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() < 2 {
			cur.Reset()
			return
		}
		tok := strings.ToLower(cur.String())
		cur.Reset()
		if isFTS5Keyword(tok) {
			return
		}
		if _, dup := seen[tok]; dup {
			return
		}
		seen[tok] = struct{}{}
		tokens = append(tokens, `"`+tok+`"`)
	}
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	if len(tokens) > 12 {
		tokens = tokens[:12]
	}
	return strings.Join(tokens, " OR ")
}

func isFTS5Keyword(tok string) bool {
	return tok == "and" || tok == "or" || tok == "not" || tok == "near"
}

func buildPlaybookAAD(tenantID, verticalID, playbookID string) []byte {
	return []byte(fmt.Sprintf("playbooks|resolution_ciphertext|%s|%s|%s", tenantID, verticalID, playbookID))
}
