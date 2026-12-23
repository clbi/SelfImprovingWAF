package appmap

import "testing"

func TestMaskPath(t *testing.T) {
	for path, want := range map[string]string{
		"/":                                  "/",
		"/orders/1042/items":                 "/orders/1042/items",
		"/users/42/":                         "/users/42/",
		"/blog/ten-tips-for-winter":          "/blog/ten-tips-for-winter",
		"/assets/main.8f3a9c2b1d0e4f5a6b.js": "/assets/main.8f3a9c2b1d0e4f5a6b.js",
		"/a/<script>alert(1)</script>":       "/a/<script>alert(1)</script>",
		"/a/' or '1'='1":                     "/a/' or '1'='1",
		"/admin;x/..;/b":                     "/admin;x/..;/b",
		"/reset-password/done":               "/reset-password/done",
		"/reset-password/x7Kp2":              "/reset-password/{masked}",
		"/reset-password/x7Kp2.js":           "/reset-password/{masked}",
		"/verify/483920":                     "/verify/{masked}",
		"/resetPassword/483920/ok":           "/resetPassword/{masked}/ok",
		"/invites/0b8f4f0e-3f5b-4b0e-9a51-6e2c2a1d9c10":      "/invites/{uuid}",
		"/files/0b8f4f0e-3f5b-4b0e-9a51-6e2c2a1d9c10":        "/files/{uuid}",
		"/r/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn": "/r/{token}",
		"/u/anna@example.com":                                "/u/{email}",
		"/u/anna%40example.com/x":                            "/u/{email}/x",
		"/p/19811218-9876":                                   "/p/{masked}",
		"/tel/0701234567":                                    "/tel/{masked}",
		"/cart;jsessionid=1A2B/pay":                          "/cart;jsessionid={masked}/pay",
		"/x/token=abc":                                       "/x/token={masked}",
	} {
		if got := MaskPath(path); got != want {
			t.Errorf("%s became %s, want %s", path, got, want)
		}
	}
}
