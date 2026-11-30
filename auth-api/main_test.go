package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSessionRotationAndRevocation(t *testing.T) {
	handler := newHandler()
	call := func(method, path, body, token string, status int) []byte {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.Code, status, response.Body.String())
		}
		return response.Body.Bytes()
	}
	readTokens := func(body []byte) tokenPair {
		t.Helper()
		var pair tokenPair
		if err := json.Unmarshal(body, &pair); err != nil || pair.AccessToken == "" || pair.RefreshToken == "" {
			t.Fatalf("invalid token response: %s (%v)", body, err)
		}
		return pair
	}
	const demo = `{"login":"demo","password":"Demo1234"}`
	const other = `{"login":"other","password":"Other1234"}`
	call(http.MethodPost, "/register", `{"login":"demo","password":"Demo123!"}`, "", 400)
	call(http.MethodPost, "/register", demo, "", 201)
	call(http.MethodPost, "/register", demo, "", 409)
	call(http.MethodPost, "/login", `{"login":"demo","password":"Wrong123"}`, "", 401)
	first := readTokens(call(http.MethodPost, "/login", demo, "", 200))
	second := readTokens(call(http.MethodPost, "/login", demo, "", 200))
	call(http.MethodPost, "/register", other, "", 201)
	otherTokens := readTokens(call(http.MethodPost, "/login", other, "", 200))
	call(http.MethodGet, "/sessions", "", first.RefreshToken, 401)

	data := call(http.MethodGet, "/sessions", "", first.AccessToken, 200)
	var sessions []sessionInfo
	if err := json.Unmarshal(data, &sessions); err != nil || len(sessions) != 2 || sessions[0].Current || !sessions[1].Current {
		t.Fatalf("expected two sessions with the older one marked current: %s (%v)", data, err)
	}
	firstID := sessions[1].ID
	refresh := `{"refresh_token":"` + first.RefreshToken + `"}`
	rotated := readTokens(call(http.MethodPost, "/refresh", refresh, "", 200))
	call(http.MethodPost, "/refresh", refresh, "", 401)
	call(http.MethodGet, "/sessions", "", first.AccessToken, 401)
	call(http.MethodPut, "/me/name", `{"name":"Alex"}`, rotated.AccessToken, 200)
	data = call(http.MethodPut, "/me/name", `{"name":"Sasha"}`, second.AccessToken, 200)
	var updated profile
	if err := json.Unmarshal(data, &updated); err != nil || updated.Login != "demo" || updated.Name != "Sasha" {
		t.Fatalf("unexpected profile: %s (%v)", data, err)
	}
	call(http.MethodDelete, "/sessions/"+firstID, "", otherTokens.AccessToken, 404)
	call(http.MethodDelete, "/sessions/"+firstID, "", second.AccessToken, 204)
	call(http.MethodGet, "/sessions", "", rotated.AccessToken, 401)
	call(http.MethodPost, "/refresh", `{"refresh_token":"`+rotated.RefreshToken+`"}`, "", 401)
	data = call(http.MethodGet, "/sessions", "", second.AccessToken, 200)
	if err := json.Unmarshal(data, &sessions); err != nil || len(sessions) != 1 || !sessions[0].Current {
		t.Fatalf("expected one remaining current session: %s (%v)", data, err)
	}
}

func TestProtectedRoutesWithoutAccessToken(t *testing.T) {
	handler := newHandler()
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/sessions", ""},
		{http.MethodDelete, "/sessions/unknown", ""},
		{http.MethodPut, "/me/name", `{"name":"Alex"}`},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
			if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("expected 401 and Bearer challenge, got %d and %v", response.Code, response.Header())
			}
		})
	}
}

func TestAccessAndRefreshExpiration(t *testing.T) {
	for _, tc := range []struct {
		name          string
		age           time.Duration
		refreshStatus int
	}{
		{"only access expired", accessTTL + time.Second, http.StatusOK},
		{"both expired", refreshTTL + time.Second, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Add(-tc.age)
			s := &session{sessionInfo: sessionInfo{ID: "test", CreatedAt: now}, owner: &user{}}
			pair := s.issueTokens(now)
			a := &api{sessions: map[string]*session{s.ID: s}}
			req := httptest.NewRequest(http.MethodGet, "/sessions", nil)
			req.Header.Set("Authorization", "Bearer "+pair.AccessToken)
			response := httptest.NewRecorder()
			a.authorize(a.listSessions).ServeHTTP(response, req)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("expired access token returned %d", response.Code)
			}

			req = httptest.NewRequest(http.MethodPost, "/refresh", strings.NewReader(`{"refresh_token":"`+pair.RefreshToken+`"}`))
			response = httptest.NewRecorder()
			a.refresh(response, req)
			if response.Code != tc.refreshStatus {
				t.Fatalf("refresh returned %d, want %d", response.Code, tc.refreshStatus)
			}
		})
	}
}
