package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/gorules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
)

// Repro from a real project: a client without a membership row was shown as
// a member "since" the moment of the request.
func TestMissingTimestampNotFoundRowAsQueryMoment(t *testing.T) {
	patterntest.DecimalWanted(t, gorules.NewMissingTimestampDefaultedToNowRule(), `package ledger

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type Group struct{ Name string }

type row struct {
	Name  string
	Since time.Time
}

func query(db *sql.DB, user string, at time.Time) (row, error) {
	var r row
	err := db.QueryRow("SELECT name, since FROM members WHERE user_id = $1 AND since <= $2", user, at).Scan(&r.Name, &r.Since)
	return r, err
}

func currentGroup(db *sql.DB, user string, at time.Time) (Group, time.Time, error) {
	r, err := query(db, user, at)
	if err == nil {
		return Group{Name: r.Name}, r.Since, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Group{}, time.Time{}, fmt.Errorf("member: %w", err)
	}
	name, since := "regular", at
	return Group{Name: name}, since, nil // want
}

func lastSeen(db *sql.DB, user string) (time.Time, error) {
	r, err := query(db, user, time.Now())
	if errors.Is(err, sql.ErrNoRows) {
		return time.Now(), nil // want
	}
	if err != nil {
		return time.Time{}, err
	}
	return r.Since, nil
}

func asOf(db *sql.DB, user string, at time.Time) (time.Time, error) {
	_, err := query(db, user, at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return at, err
}
`)
}
