//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"testing"
)

// juiceShop is OWASP Juice Shop, a web shop with a JSON API that is insecure on
// purpose. See https://owasp.org/www-project-juice-shop/.
var juiceShop = app{
	Image:  "bkimminich/juice-shop:v20.4.0@sha256:9bbaecc41791f00b002bc65931cc5ff355fbdb941fa72b06558c18dace43197b",
	Update: "bkimminich/juice-shop:v20.5.0@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09",
	Port:   3000,
	Ready:  "/rest/admin/application-version",
	Visit:  shop,
	Found:  []string{"/ftp", "/metrics", "/api-docs"},
	Attacks: []attack{
		{
			Name: "log in as the administrator with SQL injection", Method: http.MethodPost, Path: "/rest/user/login",
			ContentType: "application/json", Body: `{"email":"' or 1=1--","password":"a"}`,
			Status: http.StatusOK, Reveals: `"token"`,
		},
		{
			Name: "read all accounts with SQL injection", Method: http.MethodGet,
			Path: "/rest/products/search?q=" +
				escape("zz')) UNION SELECT id,email,password,4,5,6,7,8,9,10 FROM Users--"),
			Status: http.StatusOK, Reveals: "admin@juice-sh.op",
		},
		{
			Name: "read a backup file with a null byte", Method: http.MethodGet, Path: "/ftp/package.json.bak%2500.md",
			Status: http.StatusOK, Reveals: `"dependencies"`,
		},
		{
			Name: "store a script as an e-mail address", Method: http.MethodPost, Path: "/api/Users/",
			ContentType: "application/json",
			Body:        `{"email":"<iframe src=\"javascript:alert(` + "`xss`" + `)\">","password":"Hemligt-1"}`,
			Status:      http.StatusCreated,
		},
	},
	Secrets: []string{"Hemligt-", "eyJ0eXAi", "Svensson"},
	Reject:  []string{`"captcha"`}, // the answer to a random sum
	Misuses: []misuse{
		{
			Name: "sign up as an administrator", Kind: "unknown_field", Endpoint: "POST /api/Users",
			Status: http.StatusCreated,
			Try: func(t *testing.T, v *visitor) int {
				body := fmt.Sprintf(`{"email":"admin.%d@example.com","password":"Hemligt-1","role":"admin"}`, visitors.Add(1))
				status, _ := v.do(t, http.MethodPost, "/api/Users/", "application/json", []byte(body))
				return status
			},
		},
		{
			Name: "get money back for a negative number of products", Kind: "limits", Endpoint: "PUT /api/BasketItems/{id}",
			Status: http.StatusOK,
			Try: func(t *testing.T, v *visitor) int {
				_, basket := signUp(t, v, int(visitors.Add(1)))
				item := v.send(t, http.MethodPost, "/api/BasketItems/", http.StatusOK,
					object{"ProductId": 1, "BasketId": fmt.Sprint(basket), "quantity": 1})
				status, _ := v.do(t, http.MethodPut, fmt.Sprintf("/api/BasketItems/%d", item.number("data", "id")),
					"application/json", []byte(`{"quantity":-100}`))
				return status
			},
		},
		{
			Name: "browse the app's open file listing", Kind: "access", Endpoint: "/ftp",
			Status: http.StatusOK,
			Try: func(t *testing.T, v *visitor) int {
				status, _ := v.do(t, http.MethodGet, "/ftp", "", nil)
				return status
			},
		},
		{
			Name: "read the app's internal figures", Kind: "access", Endpoint: "/metrics",
			Status: http.StatusOK,
			Try: func(t *testing.T, v *visitor) int {
				status, _ := v.do(t, http.MethodGet, "/metrics", "", nil)
				return status
			},
		},
	},
}

// signUp creates an account, logs in and returns the e-mail address and basket.
func signUp(t *testing.T, v *visitor, n int) (email string, basket int) {
	t.Helper()
	email = fmt.Sprintf("visitor.%d.%d@example.com", n, v.serial)
	password := fmt.Sprintf("Hemligt-%d!#", n)
	v.send(t, http.MethodPost, "/api/Users/", http.StatusCreated, object{
		"email": email, "password": password, "passwordRepeat": password,
		"securityQuestion": object{"id": 2, "question": "Mother's maiden name?"}, "securityAnswer": "Svensson",
	})
	login := v.send(t, http.MethodPost, "/rest/user/login", http.StatusOK, object{"email": email, "password": password})
	v.token = login.text("authentication", "token")
	return email, login.number("authentication", "bid")
}

// shop signs up, looks around, buys something and writes a few texts.
func shop(t *testing.T, v *visitor, n int) {
	// Texts that ordinary people write, but that can look like an attack.
	reviews := []string{
		"Riktigt gott, men lite för sött. Köper gärna igen!",
		"It's the best juice I've had; 10/10 & worth the price.",
		"Select this one or the apple juice? Both are great (really).",
		"Mums! Åt den till frukost... <3",
	}
	searches := []string{"apple", "banan", "fruit press", "juice, 1000 ml", "Kärnfri melon"}
	streets := []string{"Storgatan 5 B, lgh 1102", "12 O'Connell Street", "Kungsgatan 44"}

	for _, path := range []string{"/", "/main.js", "/styles.css", "/assets/i18n/en.json", "/rest/languages",
		"/rest/admin/application-configuration", "/api/Challenges/?name=Score%20Board", "/api/Quantitys/",
		"/api/SecurityQuestions/", "/rest/products/search?q="} {
		v.get(t, path)
	}
	for i := range 2 {
		v.get(t, "/rest/products/search?q="+escape(searches[(n+i)%len(searches)]))
	}

	email, basket := signUp(t, v, n)
	v.get(t, "/rest/user/whoami")

	for i := range 2 {
		product := 1 + (n+i)%5
		v.get(t, fmt.Sprintf("/api/Products/%d?d=Wed%%20Dec%%2023%%202026", product))
		v.get(t, fmt.Sprintf("/rest/products/%d/reviews", product))
		item := v.send(t, http.MethodPost, "/api/BasketItems/", http.StatusOK,
			object{"ProductId": product, "BasketId": fmt.Sprint(basket), "quantity": 1})
		v.send(t, http.MethodPut, fmt.Sprintf("/api/BasketItems/%d", item.number("data", "id")), http.StatusOK,
			object{"quantity": 1 + (n+i)%3})
	}
	v.get(t, fmt.Sprintf("/rest/basket/%d", basket))
	v.send(t, http.MethodPut, fmt.Sprintf("/rest/products/%d/reviews", 1+n%5), http.StatusCreated,
		object{"message": reviews[n%len(reviews)], "author": email})

	v.send(t, http.MethodPost, "/api/Addresss/", http.StatusCreated, object{
		"country": "Sverige", "fullName": "Åsa Öberg-O'Hara", "mobileNum": 701234567 + n, "zipCode": "111 22",
		"streetAddress": streets[n%len(streets)], "city": "Malmö", "state": "",
	})
	v.get(t, "/api/Addresss")
	v.get(t, "/api/Deliverys")

	captcha := v.get(t, "/rest/captcha/")
	v.send(t, http.MethodPost, "/api/Feedbacks/", http.StatusCreated, object{
		"captchaId": captcha.number("captchaId"), "captcha": captcha.text("answer"),
		"comment": reviews[(n+1)%len(reviews)] + " (***" + email[3:] + ")", "rating": 1 + n%5,
	})
	v.upload(t, "/file-upload", http.StatusNoContent, "kvitto nr 1.pdf", "application/pdf", samplePDF)
	v.get(t, "/rest/order-history")
}

var samplePDF = []byte("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
