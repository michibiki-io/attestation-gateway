package bunrepo

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"time"

	"github.com/michibiki-io/attestation-gateway/internal/audit"
	"github.com/uptrace/bun"
)

type DecisionRepository struct{ db *bun.DB }

func OpenDecisions(ctx context.Context, cfg Config) (*DecisionRepository, error) {
	driver, err := normalizeStorageType(cfg.StorageType)
	if err != nil {
		return nil, err
	}
	db, dialect, err := openSQLDB(driver, cfg)
	if err != nil {
		return nil, err
	}
	applyPool(db, driver, cfg)
	if err = initializeDecisions(ctx, db, driver); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &DecisionRepository{db: bun.NewDB(db, dialect)}, nil
}

func (r *DecisionRepository) Close() error { return r.db.Close() }

func initializeDecisions(ctx context.Context, db *sql.DB, driver dialectName) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return errors.New("audit DB connection failed")
	}
	defer conn.Close()
	tables := "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
	idType := "INTEGER PRIMARY KEY AUTOINCREMENT"
	markerDDL := "CREATE TABLE attestation_schema (version VARCHAR(32) PRIMARY KEY)"
	if driver == dialectPostgres {
		if _, err = conn.ExecContext(ctx, "SELECT pg_advisory_lock(710247751091)"); err != nil {
			return errors.New("audit DB initialization lock failed")
		}
		defer releaseLock(conn, "SELECT pg_advisory_unlock(710247751091)")
		tables = "SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()"
		idType = "BIGSERIAL PRIMARY KEY"
	} else if driver == dialectMySQL {
		var ok sql.NullInt64
		if conn.QueryRowContext(ctx, "SELECT GET_LOCK(CONCAT('attestation-v1:', LEFT(SHA2(DATABASE(), 224), 40)), 28)").Scan(&ok) != nil || !ok.Valid || ok.Int64 != 1 {
			return errors.New("audit DB initialization lock failed")
		}
		defer releaseLock(conn, "SELECT RELEASE_LOCK(CONCAT('attestation-v1:', LEFT(SHA2(DATABASE(), 224), 40)))")
		tables = "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE()"
		idType = "BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY"
	}
	var runner schemaRunner = conn
	if driver != dialectMySQL {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return errors.New("audit DB initialization transaction failed")
		}
		defer tx.Rollback()
		runner = tx
		if err = initializeDecisionSchema(ctx, runner, tables, idType, markerDDL); err != nil {
			return err
		}
		return tx.Commit()
	}
	return initializeDecisionSchema(ctx, runner, tables, idType, markerDDL)
}

type schemaRunner interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func releaseLock(conn *sql.Conn, statement string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := conn.ExecContext(ctx, statement); err != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
}

func initializeDecisionSchema(ctx context.Context, runner schemaRunner, tables, idType, markerDDL string) error {
	rows, err := runner.QueryContext(ctx, tables)
	if err != nil {
		return errors.New("audit DB schema inspection failed")
	}
	names := map[string]bool{}
	for rows.Next() {
		var table string
		if rows.Scan(&table) != nil {
			_ = rows.Close()
			return errors.New("audit DB schema inspection failed")
		}
		names[table] = true
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return errors.New("audit DB schema inspection failed")
	}
	if len(names) == 0 {
		ddl := "CREATE TABLE attestation_events (id " + idType + ", occurred BIGINT NOT NULL, event VARCHAR(32) NOT NULL, result VARCHAR(8) NOT NULL, http_status INTEGER NOT NULL, code VARCHAR(64), app_id VARCHAR(63), audience VARCHAR(63))"
		for _, statement := range []string{ddl, "CREATE INDEX attestation_events_time ON attestation_events(occurred)", markerDDL, "INSERT INTO attestation_schema(version) VALUES ('attestation-v1')"} {
			if _, err = runner.ExecContext(ctx, statement); err != nil {
				return errors.New("audit DB schema initialization failed")
			}
		}
		return nil
	}
	if len(names) != 2 || !names["attestation_schema"] || !names["attestation_events"] {
		return errors.New("audit DB schema is incompatible")
	}
	versions, err := runner.QueryContext(ctx, "SELECT version FROM attestation_schema")
	if err != nil {
		return errors.New("audit DB marker is invalid")
	}
	var version string
	ok := versions.Next() && versions.Scan(&version) == nil && version == "attestation-v1" && !versions.Next() && versions.Err() == nil
	_ = versions.Close()
	if !ok {
		return errors.New("audit DB marker is invalid")
	}
	check, err := runner.QueryContext(ctx, "SELECT * FROM attestation_events WHERE 1=0")
	if err != nil {
		return errors.New("audit DB event table is incompatible")
	}
	defer check.Close()
	fields, err := check.Columns()
	const known = "[id occurred event result http_status code app_id audience]"
	if err != nil || fmt.Sprint(fields) != known {
		return errors.New("audit DB event table is incompatible")
	}
	return nil
}

func (r *DecisionRepository) AppendDecision(ctx context.Context, e audit.Decision) error {
	_, err := r.db.ExecContext(ctx, "INSERT INTO attestation_events(occurred,event,result,http_status,code,app_id,audience) VALUES (?,?,?,?,?,?,?)",
		e.Time.Unix(), e.Event, e.Result, e.HTTPStatus, e.Code, e.AppID, e.Audience)
	return err
}

func (r *DecisionRepository) filtered(f audit.DecisionFilter) *bun.SelectQuery {
	q := r.db.NewSelect().Table("attestation_events").Where("occurred >= ? AND occurred < ?", f.From.Unix(), f.To.Unix())
	for _, pair := range []struct{ column, value string }{{"event", f.Event}, {"result", f.Result}, {"app_id", f.AppID}, {"audience", f.Audience}, {"code", f.Code}} {
		if pair.value != "" {
			q.Where("? = ?", bun.Ident(pair.column), pair.value)
		}
	}
	return q
}

func (r *DecisionRepository) Decisions(ctx context.Context, f audit.DecisionFilter) ([]audit.Decision, error) {
	q := r.filtered(f).Column("id", "occurred", "event", "result", "http_status", "code", "app_id", "audience").Order("id DESC").Limit(int64(f.Limit) + 1)
	if f.BeforeID > 0 {
		q.Where("id < ?", f.BeforeID)
	}
	rows, err := q.Rows(ctx)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []audit.Decision{}
	for rows.Next() {
		var e audit.Decision
		var unix int64
		if err = rows.Scan(&e.ID, &unix, &e.Event, &e.Result, &e.HTTPStatus, &e.Code, &e.AppID, &e.Audience); err != nil {
			return nil, err
		}
		e.Time = time.Unix(unix, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

func (r *DecisionRepository) DecisionCounts(ctx context.Context, f audit.DecisionFilter) (map[string]map[string]int64, error) {
	counts := make(map[string]map[string]int64, len(audit.DecisionEvents))
	for _, event := range audit.DecisionEvents {
		results := map[string]int64{}
		for _, result := range audit.DecisionResults {
			results[result] = 0
		}
		counts[event] = results
	}
	rows, err := r.filtered(f).Column("event", "result").ColumnExpr("COUNT(*)").Group("event", "result").Rows(ctx)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var event, result string
		var count int64
		if err := rows.Scan(&event, &result, &count); err != nil {
			return nil, err
		}
		if _, ok := counts[event][result]; ok {
			counts[event][result] = count
		}
	}
	return counts, rows.Err()
}

func (r *DecisionRepository) PruneDecisions(ctx context.Context, before time.Time) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM attestation_events WHERE occurred < ?", before.Unix())
	return err
}
