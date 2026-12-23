package adminapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/clbi/SelfImprovingWAF/internal/blocklist"
)

// apiError is an error with an answer for the client.
type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.message }

func errorf(status int, code, format string, args ...any) *apiError {
	return &apiError{status, code, fmt.Sprintf(format, args...)}
}

// toAPIError translates an error from a dependency. Unknown errors get no
// details, since those belong in the log.
func toAPIError(err error) *apiError {
	var known *apiError
	var invalid *invalidConfigError
	switch {
	case errors.As(err, &known):
		return known
	case errors.As(err, &invalid):
		return errorf(http.StatusUnprocessableEntity, "invalid_config", "%v", invalid)
	case errors.Is(err, blocklist.ErrFull):
		return errorf(http.StatusConflict, "too_many_blocks", "%d addresses are already blocked; remove some first", blocklist.MaxBlocks)
	case errors.Is(err, ErrNotFound), errors.Is(err, blocklist.ErrNotFound):
		return errorf(http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, ErrRuleChanged):
		return errorf(http.StatusConflict, "rule_changed", "the rule has changed since the given version; read it again")
	case errors.Is(err, ErrRuleState):
		return errorf(http.StatusConflict, "invalid_state", "the rule's state does not allow this action")
	case errors.Is(err, ErrScanRunning):
		return errorf(http.StatusConflict, "scan_running", "a scan of the app is already running")
	case errors.Is(err, ErrNotScanned):
		return errorf(http.StatusConflict, "not_scanned", "the WAF does not scan this app; a deploy signal must list the endpoints that changed")
	case errors.Is(err, errConfigChanged):
		return errorf(http.StatusPreconditionFailed, "config_changed", "the configuration has changed; read it again")
	case errors.Is(err, errConfigReadOnly):
		return errorf(http.StatusConflict, "config_read_only", "the configuration file cannot be replaced; change it where it is managed")
	case errors.Is(err, errReload):
		return errorf(http.StatusInternalServerError, "reload_failed", "the new configuration could not be started; the previous one is still running")
	}
	return errorf(http.StatusInternalServerError, "internal", "internal error; see the WAF's log")
}

// errorBody is an error as the client sees it.
type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *apiError) body() errorBody { return errorBody{Code: e.code, Message: e.message} }

func writeError(w http.ResponseWriter, e *apiError) {
	writeJSON(w, e.status, map[string]errorBody{"error": e.body()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil { // only possible for values JSON lacks, such as NaN
		status = http.StatusInternalServerError
		b = []byte(`{"error":{"code":"internal","message":"the answer could not be encoded"}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(append(b, '\n'))
}

// checkContentType requires a type that a web page cannot send to another site
// without asking first, which the API never allows. The configuration is YAML,
// and since JSON is valid YAML, it may be sent as either.
func checkContentType(r *http.Request) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err == nil && (mediaType == "application/json" || mediaType == "application/yaml" && r.Method == http.MethodPut) {
		return nil
	}
	return errorf(http.StatusUnsupportedMediaType, "unsupported_media_type",
		"changes require Content-Type: application/json, or application/yaml for the configuration")
}

func readBody(r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, errorf(http.StatusRequestEntityTooLarge, "body_too_large", "the body is larger than %d bytes", tooLarge.Limit)
	}
	if err != nil {
		return nil, errorf(http.StatusBadRequest, "invalid_body", "the body could not be read")
	}
	return b, nil
}

// decodeBody reads a JSON object into v. An empty body leaves v unchanged.
// Unknown fields are errors, so that a misspelled field is never ignored.
func decodeBody(r *http.Request, v any) error {
	b, err := readBody(r)
	if err != nil {
		return err
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	if b[0] != '{' {
		return errorf(http.StatusBadRequest, "invalid_body", "the body must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errorf(http.StatusBadRequest, "invalid_body", "invalid body: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errorf(http.StatusBadRequest, "invalid_body", "the body must be a single JSON object")
	}
	return nil
}

// parseQuery accepts only the given parameters, each at most once and never
// empty. Being strict matters: a misspelled endpoint= must not delete all
// examples.
func parseQuery(r *http.Request, allowed ...string) (url.Values, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, errorf(http.StatusBadRequest, "invalid_query", "the query string is malformed")
	}
	for name, values := range q {
		switch {
		case !slices.Contains(allowed, name):
			return nil, errorf(http.StatusBadRequest, "invalid_query", "unknown query parameter %q", name)
		case len(values) != 1 || values[0] == "":
			return nil, errorf(http.StatusBadRequest, "invalid_query", "query parameter %q must have one value", name)
		}
	}
	return q, nil
}

// checkEndpoint checks the form "GET /orders/{id}".
func checkEndpoint(s string) error {
	method, path, _ := strings.Cut(s, " ")
	valid := method != "" && strings.HasPrefix(path, "/") &&
		!strings.ContainsFunc(method, func(c rune) bool { return (c < 'A' || c > 'Z') && c != '-' }) &&
		!strings.ContainsFunc(path, func(c rune) bool { return c <= ' ' || c == 0x7f })
	if !valid {
		return errorf(http.StatusBadRequest, "invalid_endpoint", "%q is not an endpoint such as \"GET /orders/{id}\"", s)
	}
	return nil
}

const (
	defaultLimit = 100
	maxLimit     = 1000
)

type page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

func pageLimit(q url.Values) (int, error) {
	v := q.Get("limit")
	if v == "" {
		return defaultLimit, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > maxLimit {
		return 0, errorf(http.StatusBadRequest, "invalid_query", "limit must be between 1 and %d", maxLimit)
	}
	return n, nil
}

// paginate sorts items by key and returns the page that limit and cursor ask
// for. The cursor is the last key sent, so a page stays correct when items are
// added or removed between requests.
func paginate[T any](q url.Values, items []T, key func(T) string, newestFirst bool) (page[T], error) {
	limit, err := pageLimit(q)
	if err != nil {
		return page[T]{}, err
	}
	after, err := base64.RawURLEncoding.DecodeString(q.Get("cursor"))
	if err != nil {
		return page[T]{}, errorf(http.StatusBadRequest, "invalid_query", "the cursor is not valid")
	}

	compare := strings.Compare
	if newestFirst {
		compare = func(a, b string) int { return strings.Compare(b, a) }
	}
	rest := make([]T, 0, len(items))
	for _, item := range items {
		if len(after) == 0 || compare(key(item), string(after)) > 0 {
			rest = append(rest, item)
		}
	}
	slices.SortFunc(rest, func(a, b T) int { return compare(key(a), key(b)) })
	if len(rest) <= limit {
		return page[T]{Items: rest}, nil
	}
	next := base64.RawURLEncoding.EncodeToString([]byte(key(rest[limit-1])))
	return page[T]{Items: rest[:limit], NextCursor: next}, nil
}

// timeKey is a paginate key that orders by time and then by ID.
func timeKey(t time.Time, id string) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000") + " " + id
}
