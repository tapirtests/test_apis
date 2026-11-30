package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDemoAPI(t *testing.T) {
	handler := newHandler()
	request := func(method, path, body string, wantStatus int) *httptest.ResponseRecorder {
		t.Helper()
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, httptest.NewRequest(method, path, strings.NewReader(body)))
		if result.Code != wantStatus {
			t.Fatalf("%s %s: got %d, want %d (%s)", method, path, result.Code, wantStatus, result.Body)
		}
		return result
	}

	request(http.MethodPost, "/items", `{}`, http.StatusBadRequest)
	created := request(http.MethodPost, "/items", `{"name":"Desk lamp"}`, http.StatusCreated)
	var value item
	if err := json.Unmarshal(created.Body.Bytes(), &value); err != nil || value.ID == "" || value.Name != "Desk lamp" {
		t.Fatalf("unexpected creation response: %s", created.Body)
	}
	path := "/items/" + value.ID
	read := request(http.MethodGet, path, "", http.StatusOK)
	var found item
	if err := json.Unmarshal(read.Body.Bytes(), &found); err != nil || found != value {
		t.Fatalf("unexpected read response: %s", read.Body)
	}
	request(http.MethodDelete, path, "", http.StatusNoContent)
	request(http.MethodGet, path, "", http.StatusNotFound)

	spec := request(http.MethodGet, "/swagger.json", "", http.StatusOK)
	var document struct {
		Swagger string
		Paths   map[string]map[string]struct{ OperationID string }
	}
	if err := json.Unmarshal(spec.Body.Bytes(), &document); err != nil ||
		document.Swagger != "2.0" ||
		document.Paths["/items"]["post"].OperationID != "createItem" ||
		document.Paths["/items/{id}"]["get"].OperationID != "getItem" ||
		document.Paths["/items/{id}"]["delete"].OperationID != "deleteItem" {
		t.Fatalf("unexpected Swagger document: %s", spec.Body)
	}
	for _, path := range []string{"/swagger/", "/docs"} {
		page := request(http.MethodGet, path, "", http.StatusOK)
		if !strings.Contains(page.Body.String(), "SwaggerUIBundle") || !strings.Contains(page.Body.String(), "/swagger.json") {
			t.Fatal("documentation page is missing the Swagger UI or specification URL")
		}
	}
}
