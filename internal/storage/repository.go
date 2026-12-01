package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var (
	ErrConflict          = errors.New("storage conflict")
	ErrNotFound          = errors.New("storage object not found")
	ErrBootstrapRequired = fmt.Errorf("bootstrap required: %w", ErrConflict)
)

type Repository struct{ db *sql.DB }

func New(db *sql.DB) *Repository { return &Repository{db: db} }

// PasswordHash returns only the encoded slow hash; login belongs to S4.
func (r *Repository) PasswordHash(ctx context.Context) (string, error) {
	var h string
	err := r.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='password_hash'").Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return h, err
}

// SetPasswordHash persists a bcrypt hash, never a plaintext password.
// If onlyIfUnset is true, concurrent first setup has exactly one winner.
func (r *Repository) SetPasswordHash(ctx context.Context, hash string, onlyIfUnset bool) error {
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil || cost < 12 {
		return fmt.Errorf("bcrypt hash with cost >=12 required")
	}
	query := "INSERT INTO meta(key,value) VALUES('password_hash',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
	if onlyIfUnset {
		query = "INSERT INTO meta(key,value) VALUES('password_hash',?) ON CONFLICT(key) DO NOTHING"
	}
	result, err := r.db.ExecContext(ctx, query, hash)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrConflict
	}
	return err
}

// ServerID is generated once and survives restarts and backups.
func (r *Repository) ServerID(ctx context.Context) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	if _, err := r.db.ExecContext(ctx, "INSERT INTO meta VALUES('server_id',?) ON CONFLICT(key) DO NOTHING", hex.EncodeToString(b)); err != nil {
		return "", err
	}
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='server_id'").Scan(&id)
	return id, err
}

// Timestamps are UTC Unix milliseconds. TokenHash is SHA-256 of the wire token.
type Device struct {
	ID, Name              string
	TokenHash             []byte
	CreatedAt             int64
	LastSeenAt, RevokedAt sql.NullInt64
}

func (r *Repository) CreateDevice(ctx context.Context, d Device) error {
	_, err := r.db.ExecContext(ctx, "INSERT INTO devices(id,name,token_hash,created_at) VALUES(?,?,?,?)", d.ID, d.Name, d.TokenHash, d.CreatedAt)
	return err
}
func scanDevice(row interface{ Scan(...any) error }) (Device, error) {
	var d Device
	err := row.Scan(&d.ID, &d.Name, &d.TokenHash, &d.CreatedAt, &d.LastSeenAt, &d.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return d, err
}
func (r *Repository) DeviceByTokenHash(ctx context.Context, hash []byte) (Device, error) {
	return scanDevice(r.db.QueryRowContext(ctx, "SELECT id,name,token_hash,created_at,last_seen_at,revoked_at FROM devices WHERE token_hash=?", hash))
}
func (r *Repository) Devices(ctx context.Context) ([]Device, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT id,name,token_hash,created_at,last_seen_at,revoked_at FROM devices ORDER BY created_at,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ds := []Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		ds = append(ds, d)
	}
	return ds, rows.Err()
}
func (r *Repository) TouchDevice(ctx context.Context, id string, at int64) error {
	_, err := r.db.ExecContext(ctx, "UPDATE devices SET last_seen_at=MAX(COALESCE(last_seen_at,?),?) WHERE id=? AND revoked_at IS NULL", at, at, id)
	return err
}
func (r *Repository) RevokeDevice(ctx context.Context, id string, at int64) error {
	res, err := r.db.ExecContext(ctx, "UPDATE devices SET revoked_at=COALESCE(revoked_at,?) WHERE id=?", at, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

type Staging struct {
	ID, GroupID, Generation, CreatedBy string
	Parent                             sql.NullString
	CreatedAt                          int64
}

func (r *Repository) Staging(ctx context.Context, id string) (Staging, error) {
	var s Staging
	err := r.db.QueryRowContext(ctx, "SELECT id,group_id,generation,parent,created_by,created_at FROM stagings WHERE id=?", id).Scan(&s.ID, &s.GroupID, &s.Generation, &s.Parent, &s.CreatedBy, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return s, err
}

// Generation returns the immutable publication descriptor and publication revision.
// Head instead returns the current cut revision, including appended packets.
func (r *Repository) Generation(ctx context.Context, id string) (Head, error) {
	var h Head
	err := r.db.QueryRowContext(ctx, "SELECT id,group_id,parent,staging,block_count,revision FROM generations WHERE id=?", id).Scan(&h.Generation, &h.GroupID, &h.Parent, &h.Staging, &h.BlockCount, &h.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return h, err
}

func (r *Repository) CreateStaging(ctx context.Context, s Staging) error {
	_, err := r.db.ExecContext(ctx, "INSERT INTO stagings VALUES(?,?,?,?,?,?)", s.ID, s.GroupID, s.Generation, s.Parent, s.CreatedBy, s.CreatedAt)
	return err
}
func (r *Repository) PutBlock(ctx context.Context, id string, index int, body []byte) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var committed int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM generations WHERE staging=?", id).Scan(&committed); err != nil {
		return err
	}
	if committed != 0 {
		return ErrConflict
	}
	var old []byte
	err = tx.QueryRowContext(ctx, "SELECT body FROM blocks WHERE staging=? AND idx=?", id, index).Scan(&old)
	if err == nil {
		if !bytes.Equal(old, body) {
			return ErrConflict
		}
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO blocks VALUES(?,?,?)", id, index, body); err != nil {
		return err
	}
	return tx.Commit()
}
func (r *Repository) Block(ctx context.Context, id string, index int) ([]byte, error) {
	var b []byte
	err := r.db.QueryRowContext(ctx, "SELECT body FROM blocks WHERE staging=? AND idx=?", id, index).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return b, err
}

// CleanupStaging never deletes blocks belonging to a committed generation.
func (r *Repository) CleanupStaging(ctx context.Context, now time.Time) (int64, error) {
	res, err := r.db.ExecContext(ctx, "DELETE FROM stagings WHERE created_at<? AND NOT EXISTS(SELECT 1 FROM generations WHERE staging=stagings.id)", now.Add(-7*24*time.Hour).UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type Head struct {
	Generation, GroupID string
	Parent              sql.NullString
	Staging             string
	BlockCount          int
	Revision            int64
}

func (r *Repository) Head(ctx context.Context) (Head, error) {
	var h Head
	err := r.db.QueryRowContext(ctx, "SELECT g.id,g.group_id,g.parent,g.staging,g.block_count,CAST(m.value AS INTEGER) FROM generations g JOIN meta head ON head.key='head' AND head.value=g.id JOIN meta m ON m.key='revision'").Scan(&h.Generation, &h.GroupID, &h.Parent, &h.Staging, &h.BlockCount, &h.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return h, err
}
func nextRevision(ctx context.Context, tx *sql.Tx) (int64, error) {
	var n int64
	err := tx.QueryRowContext(ctx, "UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='revision' RETURNING CAST(value AS INTEGER)").Scan(&n)
	return n, err
}

// Commit publishes a staging atomically. expected=0 means create only if empty.
// Only an exact retry of the current publication bypasses expected revision.
// It returns the current cut revision, including packets appended since publication.
func (r *Repository) Commit(ctx context.Context, id string, expected int64, blockCount int, at int64) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var rev int64
	var committedBlocks int
	var currentStaging string
	err = tx.QueryRowContext(ctx, "SELECT g.block_count, head.staging, CAST(m.value AS INTEGER) FROM generations g JOIN meta h ON h.key='head' JOIN generations head ON head.id=h.value JOIN meta m ON m.key='revision' WHERE g.staging=?", id).Scan(&committedBlocks, &currentStaging, &rev)
	if err == nil {
		// The staging and its blocks are immutable after publication; both parts
		// of the canonical descriptor {staging,blocks} must match the current head.
		if currentStaging != id || committedBlocks != blockCount {
			return 0, ErrConflict
		}
		return rev, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	var current int64
	if err = tx.QueryRowContext(ctx, "SELECT CAST(value AS INTEGER) FROM meta WHERE key='revision'").Scan(&current); err != nil {
		return 0, err
	}
	if current != expected {
		return 0, ErrConflict
	}
	var s Staging
	err = tx.QueryRowContext(ctx, "SELECT id,group_id,generation,parent,created_by,created_at FROM stagings WHERE id=?", id).Scan(&s.ID, &s.GroupID, &s.Generation, &s.Parent, &s.CreatedBy, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	var head, group string
	err = tx.QueryRowContext(ctx, "SELECT g.id,g.group_id FROM generations g JOIN meta m ON m.key='head' AND m.value=g.id").Scan(&head, &group)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if (head != "" && (group != s.GroupID || !s.Parent.Valid || s.Parent.String != head)) || (head == "" && s.Parent.Valid) {
		return 0, ErrConflict
	}
	var count, max int
	if err = tx.QueryRowContext(ctx, "SELECT count(*),COALESCE(max(idx),-1) FROM blocks WHERE staging=?", id).Scan(&count, &max); err != nil {
		return 0, err
	}
	if blockCount < 0 || blockCount > 256 || count != blockCount || max != blockCount-1 {
		return 0, ErrConflict
	}
	rev, err = nextRevision(ctx, tx)
	if err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO generations VALUES(?,?,?,?,?,?,?)", s.Generation, s.GroupID, s.Parent, id, blockCount, at, rev); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO meta VALUES('head',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", s.Generation); err != nil {
		return 0, err
	}
	return rev, tx.Commit()
}

type Packet struct {
	Seq                          int64
	Generation, ObjectID, Device string
	Body                         []byte
	CreatedAt, Revision          int64
}

// AppendPacket acknowledges only after durable commit. Duplicate identical bytes
// return the original sequence without advancing revision in the current generation.
func (r *Repository) AppendPacket(ctx context.Context, p Packet) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var head string
	err = tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='head'").Scan(&head)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if head != p.Generation {
		// 22-sync-contract.md:135 and plasma-sync-server.md:89:
		// old generations require bootstrap, including retries after lost ACK.
		return 0, ErrBootstrapRequired
	}
	var seq int64
	var body []byte
	err = tx.QueryRowContext(ctx, "SELECT seq,body FROM packets WHERE generation=? AND object_id=?", p.Generation, p.ObjectID).Scan(&seq, &body)
	if err == nil {
		if !bytes.Equal(body, p.Body) {
			return 0, ErrConflict
		}
		return seq, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	rev, err := nextRevision(ctx, tx)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO packets(seq,generation,object_id,device,body,created_at,revision) VALUES(?,?,?,?,?,?,?)", rev, p.Generation, p.ObjectID, p.Device, p.Body, p.CreatedAt, rev)
	if err != nil {
		return 0, err
	}
	return rev, tx.Commit()
}

// Packets reads one generation bounded by an inspected revision and sequence cursor.
func (r *Repository) Packets(ctx context.Context, generation string, after, revision int64, limit int) ([]Packet, error) {
	if limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("packet page limit must be 1..1000")
	}
	rows, err := r.db.QueryContext(ctx, "SELECT seq,generation,object_id,device,body,created_at,revision FROM packets WHERE generation=? AND seq>? AND revision<=? ORDER BY seq LIMIT ?", generation, after, revision, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ps := []Packet{}
	for rows.Next() {
		var p Packet
		if err := rows.Scan(&p.Seq, &p.Generation, &p.ObjectID, &p.Device, &p.Body, &p.CreatedAt, &p.Revision); err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}
	return ps, rows.Err()
}
