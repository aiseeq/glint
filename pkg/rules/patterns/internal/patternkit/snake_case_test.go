package patternkit

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSnakeCase(t *testing.T) {
	for name, want := range map[string]string{
		"ChannelName":    "channel_name",
		"UserID":         "user_id",
		"HTTPCode":       "http_code",
		"IsActive":       "is_active",
		"IDs":            "ids",
		"URLs":           "urls",
		"UserIDs":        "user_ids",
		"UserIDsCount":   "user_ids_count",
		"HTTPStatus":     "http_status",
		"OAuth":          "oauth",
		"UserOAuthToken": "user_oauth_token",
		"IPv4":           "ipv4",
		"IPv6Address":    "ipv6_address",
	} {
		assert.Equal(t, want, SnakeCase(name), name)
	}
}
