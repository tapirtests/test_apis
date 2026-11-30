package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type item struct {
	ID   string `json:"id" binding:"required" example:"1"`
	Name string `json:"name" binding:"required" example:"Desk lamp"`
}

type createItemRequest struct {
	Name string `json:"name" binding:"required" minLength:"1" example:"Desk lamp"`
}

type errorResponse struct {
	Error string `json:"error"`
}

type api struct {
	mu    sync.Mutex
	next  uint64
	items map[string]item
}

// @Summary Create an item
// @ID createItem
// @Accept json
// @Param body body createItemRequest true "Item to create"
// @Success 201 {object} item
// @Header 201 {string} Location "Path to the created item"
// @Failure 400 {object} errorResponse
// @Router /items [post]
func (a *api) create(w http.ResponseWriter, r *http.Request) {
	var input createItemRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "expected a JSON object with a name"})
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	if decoder.Decode(new(any)) != io.EOF || input.Name == "" {
		writeJSON(w, http.StatusBadRequest, errorResponse{Error: "expected a single JSON object with a non-empty name"})
		return
	}

	a.mu.Lock()
	a.next++
	value := item{ID: strconv.FormatUint(a.next, 10), Name: input.Name}
	a.items[value.ID] = value
	a.mu.Unlock()
	w.Header().Set("Location", "/items/"+value.ID)
	writeJSON(w, http.StatusCreated, value)
}

// @Summary Get an item by ID
// @ID getItem
// @Param id path string true "Item ID"
// @Success 200 {object} item
// @Failure 404 {object} errorResponse
// @Router /items/{id} [get]
func (a *api) get(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	value, exists := a.items[r.PathValue("id")]
	a.mu.Unlock()
	if !exists {
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "item not found"})
		return
	}
	writeJSON(w, http.StatusOK, value)
}

// @Summary Delete an item by ID
// @ID deleteItem
// @Param id path string true "Item ID"
// @Success 204 "Item deleted"
// @Failure 404 {object} errorResponse
// @Router /items/{id} [delete]
func (a *api) remove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.mu.Lock()
	_, exists := a.items[id]
	delete(a.items, id)
	a.mu.Unlock()
	if !exists {
		writeJSON(w, http.StatusNotFound, errorResponse{Error: "item not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
	a := &api{items: make(map[string]item)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /items", a.create)
	mux.HandleFunc("GET /items/{id}", a.get)
	mux.HandleFunc("DELETE /items/{id}", a.remove)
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

// @title Tapir Demo API
// @version 1.0.0
// @BasePath /
// @Produce json
func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	flag.Parse()
	server := &http.Server{
		Addr: *addr, Handler: newHandler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
	}
	log.Printf("Tapir Demo API listening on %s", *addr)
	log.Fatal(server.ListenAndServe())
}
