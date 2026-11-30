package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	accessTTL  = 15 * time.Minute
	refreshTTL = 7 * 24 * time.Hour
)

var passwordPattern = regexp.MustCompile("^[A-Za-z0-9]{8,}$")

type credentials struct {
	Login    string `json:"login" binding:"required" example:"demo"`
	Password string `json:"password" binding:"required" minLength:"8" example:"Demo1234"` // ASCII letters and digits only.
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required"`
}

type nameRequest struct {
	Name string `json:"name" binding:"required" example:"Alex"`
}

type profile struct {
	Login string `json:"login"`
	Name  string `json:"name,omitempty"`
}

type user struct {
	profile
	salt     [16]byte
	password []byte
}

type tokenPair struct {
	AccessToken      string    `json:"access_token"`
	RefreshToken     string    `json:"refresh_token"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

type sessionInfo struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Current   bool      `json:"current"`
}

type session struct {
	sessionInfo
	owner                   *user
	accessUntil             time.Time
	accessHash, refreshHash [sha256.Size]byte
}

func (s *session) issueTokens(now time.Time) tokenPair {
	access, refresh := rand.Text(), rand.Text()
	s.accessHash = sha256.Sum256([]byte(access))
	s.refreshHash = sha256.Sum256([]byte(refresh))
	s.accessUntil = now.Add(accessTTL)
	s.ExpiresAt = now.Add(refreshTTL)
	return tokenPair{access, refresh, s.accessUntil, s.ExpiresAt}
}

type errorResponse struct {
	Error string `json:"error"`
}

type api struct {
	mu       sync.Mutex
	users    map[string]*user
	sessions map[string]*session
}

func (a *api) activeSessions(now time.Time) map[string]*session {
	for id, s := range a.sessions {
		if !now.Before(s.ExpiresAt) {
			delete(a.sessions, id)
		}
	}
	return a.sessions
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dest any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	return decoder.Decode(dest) == nil && decoder.Decode(new(any)) == io.EOF
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorResponse{Error: message})
}

// @Summary Register a user
// @ID register
// @Accept json
// @Param body body credentials true "Login and password"
// @Success 201 {object} profile
// @Failure 400 {object} errorResponse
// @Failure 409 {object} errorResponse
// @Router /register [post]
func (a *api) register(w http.ResponseWriter, r *http.Request) {
	var input credentials
	if !decodeJSON(w, r, &input) || strings.TrimSpace(input.Login) == "" || !passwordPattern.MatchString(input.Password) {
		fail(w, http.StatusBadRequest, "provide a login and a password of at least 8 ASCII letters or digits")
		return
	}
	input.Login = strings.TrimSpace(input.Login)
	u := &user{profile: profile{Login: input.Login}}
	rand.Read(u.salt[:])
	u.password = passwordHash(input.Password, u.salt)
	a.mu.Lock()
	_, exists := a.users[u.Login]
	if !exists {
		a.users[u.Login] = u
	}
	a.mu.Unlock()
	if exists {
		fail(w, http.StatusConflict, "login already exists")
		return
	}
	writeJSON(w, http.StatusCreated, profile{Login: input.Login})
}

func passwordHash(password string, salt [16]byte) []byte {
	hash, err := pbkdf2.Key(sha256.New, password, salt[:], 600_000, sha256.Size)
	if err != nil {
		panic(err)
	}
	return hash
}

// @Summary Log in and create a session
// @ID login
// @Accept json
// @Param body body credentials true "Login and password"
// @Success 200 {object} tokenPair
// @Failure 400 {object} errorResponse
// @Failure 401 {object} errorResponse
// @Router /login [post]
func (a *api) login(w http.ResponseWriter, r *http.Request) {
	var input credentials
	if !decodeJSON(w, r, &input) || strings.TrimSpace(input.Login) == "" || input.Password == "" {
		fail(w, http.StatusBadRequest, "provide a login and password")
		return
	}
	a.mu.Lock()
	u := a.users[strings.TrimSpace(input.Login)]
	a.mu.Unlock()
	var salt [16]byte
	if u != nil {
		salt = u.salt
	}
	hash := passwordHash(input.Password, salt)
	if u == nil || subtle.ConstantTimeCompare(hash, u.password) != 1 {
		fail(w, http.StatusUnauthorized, "invalid login or password")
		return
	}
	a.mu.Lock()
	now := time.Now().UTC()
	s := &session{sessionInfo: sessionInfo{ID: rand.Text(), CreatedAt: now}, owner: u}
	tokens := s.issueTokens(now)
	a.activeSessions(now)[s.ID] = s
	a.mu.Unlock()
	writeTokens(w, tokens)
}

// @Summary Refresh tokens for an existing session
// @Description Rotates both tokens and invalidates the previous pair.
// @ID refresh
// @Accept json
// @Param body body refreshRequest true "Current refresh token"
// @Success 200 {object} tokenPair
// @Failure 400 {object} errorResponse
// @Failure 401 {object} errorResponse
// @Router /refresh [post]
func (a *api) refresh(w http.ResponseWriter, r *http.Request) {
	var input refreshRequest
	if !decodeJSON(w, r, &input) || input.RefreshToken == "" {
		fail(w, http.StatusBadRequest, "provide a refresh token")
		return
	}
	hash := sha256.Sum256([]byte(input.RefreshToken))
	a.mu.Lock()
	now := time.Now().UTC()
	for _, s := range a.activeSessions(now) {
		if subtle.ConstantTimeCompare(hash[:], s.refreshHash[:]) == 1 {
			tokens := s.issueTokens(now)
			a.mu.Unlock()
			writeTokens(w, tokens)
			return
		}
	}
	a.mu.Unlock()
	fail(w, http.StatusUnauthorized, "invalid or expired refresh token")
}

func writeTokens(w http.ResponseWriter, tokens tokenPair) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, tokens)
}

// authorize holds the state lock through the operation so revocation and refresh
// cannot interleave with an authorized change.
func (a *api) authorize(handler func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			hash := sha256.Sum256([]byte(parts[1]))
			a.mu.Lock()
			defer a.mu.Unlock()
			now := time.Now().UTC()
			for _, s := range a.activeSessions(now) {
				if now.Before(s.accessUntil) && subtle.ConstantTimeCompare(hash[:], s.accessHash[:]) == 1 {
					handler(w, r, s)
					return
				}
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(w, http.StatusUnauthorized, "invalid or expired access token")
	}
}

// @Summary List active sessions for the current user
// @ID listSessions
// @Security BearerAuth
// @Success 200 {array} sessionInfo
// @Failure 401 {object} errorResponse
// @Router /sessions [get]
func (a *api) listSessions(w http.ResponseWriter, r *http.Request, current *session) {
	result := make([]sessionInfo, 0)
	for _, s := range a.sessions {
		if s.owner == current.owner {
			info := s.sessionInfo
			info.Current = s == current
			result = append(result, info)
		}
	}
	slices.SortFunc(result, func(a, b sessionInfo) int {
		if order := b.CreatedAt.Compare(a.CreatedAt); order != 0 {
			return order
		}
		return strings.Compare(a.ID, b.ID)
	})
	writeJSON(w, http.StatusOK, result)
}

// @Summary Revoke a session for the current user
// @ID deleteSession
// @Security BearerAuth
// @Param id path string true "Session ID"
// @Success 204 "Session revoked"
// @Failure 401 {object} errorResponse
// @Failure 404 {object} errorResponse
// @Router /sessions/{id} [delete]
func (a *api) deleteSession(w http.ResponseWriter, r *http.Request, current *session) {
	id := r.PathValue("id")
	target := a.sessions[id]
	if target == nil || target.owner != current.owner {
		fail(w, http.StatusNotFound, "session not found")
		return
	}
	delete(a.sessions, id)
	w.WriteHeader(http.StatusNoContent)
}

// @Summary Set or update the current user's display name
// @ID setName
// @Security BearerAuth
// @Accept json
// @Param body body nameRequest true "Display name"
// @Success 200 {object} profile
// @Failure 400 {object} errorResponse
// @Failure 401 {object} errorResponse
// @Router /me/name [put]
func (a *api) setName(w http.ResponseWriter, r *http.Request, current *session) {
	var input nameRequest
	if !decodeJSON(w, r, &input) || strings.TrimSpace(input.Name) == "" {
		fail(w, http.StatusBadRequest, "provide a non-empty name")
		return
	}
	current.owner.Name = strings.TrimSpace(input.Name)
	writeJSON(w, http.StatusOK, current.owner.profile)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write response: %v", err)
	}
}

//go:generate go run github.com/swaggo/swag/cmd/swag@v1.16.6 init --outputTypes json

//go:embed docs/swagger.json
var swaggerJSON []byte

//go:embed docs/index.html
var swaggerUI []byte

func newHandler() http.Handler {
	a := &api{users: make(map[string]*user), sessions: make(map[string]*session)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", a.register)
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("POST /refresh", a.refresh)
	mux.HandleFunc("GET /sessions", a.authorize(a.listSessions))
	mux.HandleFunc("DELETE /sessions/{id}", a.authorize(a.deleteSession))
	mux.HandleFunc("PUT /me/name", a.authorize(a.setName))
	mux.HandleFunc("GET /swagger.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		http.ServeContent(w, r, "swagger.json", time.Time{}, bytes.NewReader(swaggerJSON))
	})
	serveSwaggerUI := func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(swaggerUI))
	}
	mux.HandleFunc("GET /swagger/{$}", serveSwaggerUI)
	mux.HandleFunc("GET /docs", serveSwaggerUI)
	return mux
}

// @title Tapir Auth API
// @version 1.0.0
// @BasePath /
// @Produce json
// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
// @description Enter Bearer followed by a space and the access token.
func main() {
	addr := flag.String("addr", "127.0.0.1:8081", "HTTP listen address")
	flag.Parse()
	server := &http.Server{
		Addr: *addr, Handler: newHandler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
	}
	log.Printf("Tapir Auth API listening on %s", *addr)
	log.Fatal(server.ListenAndServe())
}
