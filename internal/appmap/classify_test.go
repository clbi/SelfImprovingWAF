package appmap

import "testing"

func TestSensitiveName(t *testing.T) {
	for _, n := range []string{"password", "newPassword", "user.first_name", "firstName", "lösenord",
		"kundEpost", "personnummer", "csrf_token", "X-Api-Key", "accesstoken", "shipping.zip", "comment", "lat",
		"userpwd", "passcode", "pinkod", "cardnumber", "kortnummer", "licensekey", "dateofbirth"} {
		if !sensitiveName(n) {
			t.Errorf("%q should be sensitive", n)
		}
	}
	for _, n := range []string{"page", "quantity", "sort", "color", "items[].price", "category", "monkey", "platform"} {
		if sensitiveName(n) {
			t.Errorf("%q should not be sensitive", n)
		}
	}
}

func TestSensitiveValue(t *testing.T) {
	for _, v := range []string{"mejla anna@example.com nu", "070-123 45 67", "+46701234567", "811218-9876", "811218 9876",
		"198112189876", "4111 1111 1111 1111", "192.168.1.20", "9f86d081884c7d659a2feaa0c55ad015",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N"} {
		if !sensitiveValue(v) {
			t.Errorf("%q should be sensitive", v)
		}
	}
	for _, v := range []string{"röd cykel", "42", "2026-12-23", "my-summer-post-2024", "price_asc", "19.90", "1.2.3"} {
		if sensitiveValue(v) {
			t.Errorf("%q should not be sensitive", v)
		}
	}
}

func TestStorable(t *testing.T) {
	for v, want := range map[string]bool{
		"red": true, "röd cykel": true, "https://example.com/a": true,
		"https://example.com/a?key=1":          false,
		"3f2504e0-4f89-41d3-9a0c-0305e82c3301": false,
		"a\nb":                                 false,
		"en lång text som någon har skrivit själv och som ingen kan veta vad den innehåller": false,
	} {
		if got := storable(classify(v), v); got != want {
			t.Errorf("%q: got %v, want %v", v, got, want)
		}
	}
}
