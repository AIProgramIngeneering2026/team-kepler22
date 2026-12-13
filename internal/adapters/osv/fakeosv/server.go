// Package fakeosv предоставляет управляемый fake HTTP-сервер OSV.dev для интеграционных и контрактных тестов.
package fakeosv

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"
)

// Step описывает один ответ fake-сервера на POST /v1/querybatch.
type Step struct {
	Status      int
	ContentType string // если пусто, заголовок Content-Type не выставляется
	Body        string
	Delay       time.Duration
}

// Server имитирует внешний сервис OSV.dev на локальном httptest.Server.
type Server struct {
	srv      *httptest.Server
	mu       sync.Mutex
	steps    []Step
	requests int
	lastBody []byte
}

// New запускает локальный fake-сервер OSV.dev. Закрывается через Close().
func New() *Server {
	s := &Server{}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// URL возвращает базовый адрес fake-сервера для подстановки в Config.BaseURL.
func (s *Server) URL() string { return s.srv.URL }

// Close останавливает fake-сервер.
func (s *Server) Close() { s.srv.Close() }

// Requests возвращает число HTTP-запросов, полученных сервером.
func (s *Server) Requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// LastBody возвращает тело последнего полученного запроса.
func (s *Server) LastBody() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.lastBody...)
}

// SetSteps задаёт последовательность ответов. Когда шаги заканчиваются, повторяется последний шаг.
func (s *Server) SetSteps(steps ...Step) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.steps = append([]Step(nil), steps...)
	s.requests = 0
}

// SetResponse задаёт один постоянный ответ для всех последующих запросов.
func (s *Server) SetResponse(status int, contentType, body string) {
	s.SetSteps(Step{Status: status, ContentType: contentType, Body: body})
}

// SuccessBatchBody собирает валидный JSON-ответ OSV /v1/querybatch для тестов.
func SuccessBatchBody(results any) string {
	b, err := json.Marshal(map[string]any{"results": results})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	var raw []byte
	if r.Body != nil {
		raw, _ = io.ReadAll(r.Body)
	}

	s.mu.Lock()
	idx := s.requests
	s.requests++
	s.lastBody = raw
	var step Step
	if len(s.steps) > 0 {
		if idx >= len(s.steps) {
			idx = len(s.steps) - 1
		}
		step = s.steps[idx]
	} else {
		step = Step{Status: http.StatusOK, ContentType: "application/json", Body: `{"results":[]}`}
	}
	s.mu.Unlock()

	if step.Delay > 0 {
		select {
		case <-time.After(step.Delay):
		case <-r.Context().Done():
			return
		}
	}

	if step.ContentType != "" {
		w.Header().Set("Content-Type", step.ContentType)
	}
	status := step.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(step.Body))
}
