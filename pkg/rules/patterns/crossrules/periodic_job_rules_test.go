package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/dbrules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

// A feed read page by page from a cursor that rejects the whole page for one
// record the converter refuses never moves past that record.
func TestCursorFeedBlockedByRejectedRecord(t *testing.T) {
	assert.Equal(t, []string{"feed/client.go:30", "feed/sync.go:29"}, patterntest.TypedFuncFindings(t, dbrules.NewCursorFeedBlockedByRejectedRecordRule(), map[string]string{
		"feed/client.go": `package feed

import (
	"context"
	"errors"
	"fmt"
)

type wireItem struct {
	ID     string ` + "`json:\"id\"`" + `
	Client string ` + "`json:\"client\"`" + `
}

type Item struct {
	ID     string
	Client string
}

type Page struct {
	Items      []Item
	NextCursor string
}

type Client struct{ wire []wireItem }

func (c *Client) List(ctx context.Context, cursor string) (*Page, error) {
	page := &Page{}
	for i, w := range c.wire {
		item, err := w.toItem()
		if err != nil {
			return nil, fmt.Errorf("item %d: %w", i, err)
		}
		page.Items = append(page.Items, item)
	}
	return page, nil
}

func (w wireItem) toItem() (Item, error) {
	if w.ID == "" {
		return Item{}, errors.New("empty id")
	}
	if w.Client == "" {
		return Item{}, errors.New("empty client")
	}
	return Item{ID: w.ID, Client: w.Client}, nil
}

// All lists a table that has no cursor: one bad row fails the read.
func (c *Client) All(ctx context.Context) ([]Item, error) {
	var items []Item
	for _, w := range c.wire {
		item, err := w.toItem()
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}
`,
		"feed/sync.go": `package feed

import (
	"context"
	"errors"
)

type Order struct{ ID string }

type Store struct{}

func (s *Store) SavePage(ctx context.Context, orders []Order, cursor string) error { return nil }

func toOrder(item Item) (Order, error) {
	if item.ID == "" {
		return Order{}, errors.New("empty id")
	}
	return Order{ID: item.ID}, nil
}

func Sync(ctx context.Context, c *Client, s *Store, cursor string) error {
	page, err := c.raw(ctx, cursor)
	if err != nil {
		return err
	}
	var orders []Order
	for _, item := range page.Items {
		o, err := toOrder(item)
		if err != nil {
			return err
		}
		orders = append(orders, o)
	}
	return s.SavePage(ctx, orders, page.NextCursor)
}

func (c *Client) raw(ctx context.Context, cursor string) (*Page, error) { return &Page{}, nil }
`,
		// The record that cannot be fully read is kept with its defect.
		"marked/client.go": `package marked

import (
	"context"
	"errors"
	"fmt"
)

type wireItem struct {
	ID     string
	Client string
}

type Item struct {
	ID        string
	Client    string
	DataIssue string
}

type Client struct{ wire []wireItem }

func (c *Client) List(ctx context.Context, cursor string) ([]Item, error) {
	var items []Item
	for i, w := range c.wire {
		item, err := w.toItem()
		if err != nil {
			return nil, fmt.Errorf("item %d: %w", i, err)
		}
		items = append(items, item)
	}
	return items, nil
}

func (w wireItem) toItem() (Item, error) {
	if w.ID == "" {
		return Item{}, errors.New("empty id")
	}
	item := Item{ID: w.ID, Client: w.Client}
	if w.Client == "" {
		item.DataIssue = "no client"
	}
	return item, nil
}
`,
	}))
}
