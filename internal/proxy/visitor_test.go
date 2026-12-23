package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVisitorHeadersCannotBeFaked(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "81.2.3.4:99"
	r.Header.Add("X-Real-IP", "6.6.6.6")
	r.Header.Add("X-Real-IP", "7.7.7.7")
	r.Header.Set("CF-Connecting-IP", "6.6.6.6")
	r.Header["True_client-IP"] = []string{"6.6.6.6"}
	r.Header.Set("Accept", "text/html")
	var got http.Header
	VisitorHeaders(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header
	})).ServeHTTP(httptest.NewRecorder(), r)
	want := "map[Accept:[text/html] Cf-Connecting-Ip:[81.2.3.4] X-Real-Ip:[81.2.3.4]]"
	if fmt.Sprint(got) != want {
		t.Errorf("headers = %v, want %s", got, want)
	}
	if len(r.Header.Values("X-Real-IP")) != 2 {
		t.Error("the original request was changed")
	}
}
