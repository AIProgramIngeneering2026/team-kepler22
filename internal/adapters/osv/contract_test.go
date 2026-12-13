package osv_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	osvadapter "github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/adapters/osv/fakeosv"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/tool"
	"github.com/AIProgramIngeneering2026/team-kepler22/internal/vuln"
)

// 6.2: тело валидно и читается как JSON, но заголовок Content-Type нарушает контракт (не application/json).
func Test_OSVAdapter_Contract_WhenContentTypeInvalidWithReadableJSON_FailsJobWithBadResponse(t *testing.T) {
	validJSON := fakeosv.SuccessBatchBody([]map[string]any{
		{
			"vulns": []map[string]any{
				{"id": "GHSA-jfh8-c2jp-5v3q", "aliases": []string{"CVE-2021-44228"}},
			},
		},
	})

	cases := []struct {
		name        string
		contentType string
	}{
		{name: "text_plain_with_valid_json_body", contentType: "text/plain; charset=utf-8"},
		{name: "missing_content_type_header", contentType: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			fake := fakeosv.New()
			defer fake.Close()
			fake.SetResponse(http.StatusOK, tc.contentType, validJSON)

			client := osvadapter.New(osvadapter.Config{BaseURL: fake.URL()})
			h := startProjectWithOSV(t, client)

			// Act
			result := h.submitAndWait(t)

			// Assert
			if result.Status != "failed" || result.Error == nil || result.Error.Code != "bad_source_response" || result.Report != nil {
				t.Fatalf("ожидали failed(bad_source_response) и report=nil, получили %+v", result)
			}
		})
	}
}

// 6.2: проверка HTTP-статусов по контракту OSV (4xx -> ErrBadResponse, 5xx -> ErrSourceUnavailable).
func Test_OSVAdapter_Contract_WhenStatusIsNon200_ReturnsExpectedToolError(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		wantErr error
	}{
		{name: "status_400_is_bad_response", status: http.StatusBadRequest, wantErr: tool.ErrBadResponse},
		{name: "status_404_is_bad_response", status: http.StatusNotFound, wantErr: tool.ErrBadResponse},
		{name: "status_503_is_source_unavailable", status: http.StatusServiceUnavailable, wantErr: tool.ErrSourceUnavailable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			fake := fakeosv.New()
			defer fake.Close()
			fake.SetResponse(tc.status, "application/json", `{"message":"error"}`)
			client := osvadapter.New(osvadapter.Config{BaseURL: fake.URL()})

			// Act
			_, err := client.Query(context.Background(), []vuln.Component{{Name: "log4j-core", Version: "2.14.1"}})

			// Assert
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("status=%d: ожидали %v, получили %v", tc.status, tc.wantErr, err)
			}
		})
	}
}

// 6.3 (регрессионный тест): статус 200 OK и Content-Type: application/json соблюдены,
// но содержимое ответа нарушает контракт (нет поля results, обрезанный список results или уязвимость без id).
// Job обязан завершиться failed(bad_source_response), а не ложным done с пустым списком уязвимостей.
func Test_OSVAdapter_ContentRegression_WhenResultsMissingOrTruncated_FailsJobInsteadOfDone(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "missing_results_field", body: `{"status":"maintenance"}`},
		{name: "truncated_empty_results_array", body: `{"results":[]}`},
		{name: "vuln_with_empty_id", body: `{"results":[{"vulns":[{"id":""}]}]}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Arrange
			fake := fakeosv.New()
			defer fake.Close()
			fake.SetResponse(http.StatusOK, "application/json", tc.body)

			client := osvadapter.New(osvadapter.Config{BaseURL: fake.URL()})
			h := startProjectWithOSV(t, client)

			// Act
			result := h.submitAndWait(t)

			// Assert
			if result.Status != "failed" || result.Error == nil || result.Error.Code != "bad_source_response" || result.Report != nil {
				t.Fatalf("ожидали failed(bad_source_response) и report=nil, получили status=%s err=%+v report=%+v",
					result.Status, result.Error, result.Report)
			}
		})
	}
}
