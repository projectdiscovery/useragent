package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSearchUserAgents(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	const success = `{"result": {"code": "success"}, "search_results": {"user_agents": [{"user_agent": "Mozilla/5.0"}]}}`
	const failure = `{"result": {"code": "error", "message_code": "bad_key", "message": "Key ` + key + ` is invalid"}}`

	tests := []struct {
		name, body, want string
		status           int
	}{
		{"success", success, "", http.StatusOK},
		{"error", failure, "400 Bad Request: bad_key", http.StatusBadRequest},
		{"no user agents", `{}`, "the response has no user agents", http.StatusOK},
		{"error with status 200", failure, "200 OK: bad_key", http.StatusOK},
		{"error page", "<html></html>", "unexpected status 502 Bad Gateway", http.StatusBadGateway},
		{"not json", "<html></html>", "could not decode the response: invalid character '<' looking for beginning of value", http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, key, r.Header.Get("X-API-KEY"))
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()

			response, err := searchUserAgents(srv.Client(), srv.URL, key)
			if tt.want != "" {
				require.EqualError(t, err, tt.want)
				return
			}
			require.NoError(t, err)
			require.Len(t, response.SearchResults.UserAgents, 1)
			require.Equal(t, "Mozilla/5.0", response.SearchResults.UserAgents[0].UserAgent)
		})
	}
}
