package appmap

import (
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	integerRE = regexp.MustCompile(`^-?[0-9]{1,18}$`)
	decimalRE = regexp.MustCompile(`^-?[0-9]{1,15}[.,][0-9]{1,15}$`)
	uuidRE    = regexp.MustCompile(`^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$`)
	emailRE   = regexp.MustCompile(`[^\s@<>"/:]+@[^\s@<>"/:]+\.[\pL]{2,}`)
	wordRE    = regexp.MustCompile(`^[\pL\pN_-]+$`)
	tokenRE   = regexp.MustCompile(`^[A-Za-z0-9_\-+/=.~]+$`)
	phoneRE   = regexp.MustCompile(`^(?:\+|0)[0-9 ()/-]{7,18}$`)
	// personRE matches Swedish personal identity numbers.
	personRE = regexp.MustCompile(`\b(?:[0-9]{2})?([0-9]{6})[-+ ]?([0-9]{4})\b`)
	cardRE   = regexp.MustCompile(`\b[0-9](?:[ -]?[0-9]){12,18}\b`)
)

// maxClassified is the length above which a value is just called text. It keeps
// large values from slowing requests down.
const maxClassified = 1024

// classify says what a value looks like.
func classify(v string) Kind {
	switch {
	case len(v) > maxClassified:
		return KindText
	case v == "":
		return KindEmpty
	case v == "true" || v == "false":
		return KindBool
	case integerRE.MatchString(v):
		return KindInteger
	case decimalRE.MatchString(v):
		return KindDecimal
	case uuidRE.MatchString(v):
		return KindUUID
	case isTime(v, time.DateOnly):
		return KindDate
	case isTime(v, time.RFC3339, "2006-01-02T15:04", "2006-01-02T15:04:05", time.DateTime):
		return KindTime
	case emailRE.FindString(v) == v:
		return KindEmail
	case isURL(v):
		return KindURL
	case looksRandom(v):
		return KindToken
	case wordRE.MatchString(v):
		return KindWord
	}
	return KindText
}

func isTime(v string, layouts ...string) bool {
	if len(v) < len(time.DateOnly) || len(v) > 40 {
		return false
	}
	for _, l := range layouts {
		if _, err := time.Parse(l, v); err == nil {
			return true
		}
	}
	return false
}

func isURL(v string) bool {
	if !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
		return false
	}
	u, err := url.Parse(v)
	return err == nil && u.Host != ""
}

// looksRandom reports whether v looks like a key, hash or session token rather
// than something a person wrote: a long unbroken run that mixes digits with
// letters, or that switches between upper and lower case all the time.
func looksRandom(v string) bool {
	if len(v) < 16 || !tokenRE.MatchString(v) {
		return false
	}
	for _, run := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("-_./", r) }) {
		if len(run) < 16 {
			continue
		}
		digits, letters, switches := 0, 0, 0
		var prev rune
		for _, r := range run {
			if unicode.IsDigit(r) {
				digits++
			} else {
				letters++
			}
			if prev != 0 && unicode.IsUpper(r) != unicode.IsUpper(prev) {
				switches++
			}
			prev = r
		}
		if (digits > 0 && letters > 0) || switches > len(run)/3 {
			return true
		}
	}
	return false
}

// Placeholders in path templates and in the names of fields.
const (
	namePlaceholder = "{name}"
	filePlaceholder = "{file}"
	textPlaceholder = "{text}"
)

var placeholders = map[Kind]string{
	KindInteger: "{id}",
	KindDecimal: "{id}",
	KindUUID:    "{uuid}",
	KindDate:    "{date}",
	KindTime:    "{date}",
	KindEmail:   "{email}",
	KindToken:   "{token}",
	KindURL:     textPlaceholder,
	KindEmpty:   textPlaceholder,
}

// staticExt are files that a build step often names after their content. They
// share one endpoint for each folder. Other extensions stay literal, so that
// something like /backup.zip stands out.
var staticExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true,
	".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".webp": true,
	".avif": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true,
}

// templateSegment turns a path segment into its place in the template: a
// placeholder when it is clearly a value, otherwise the segment itself.
func templateSegment(seg string, last bool) string {
	if last {
		if ext := path.Ext(seg); staticExt[ext] {
			return filePlaceholder + ext
		}
	}
	return templateName(seg, wordRE.MatchString(seg) || !strings.ContainsFunc(seg, func(r rune) bool {
		return !unicode.IsPrint(r) || strings.ContainsRune(" {}<>\"'\\`|^", r)
	}))
}

// templateName does the same for the name of a field, since objects may use
// ids or addresses as keys.
func templateName(name string, plain bool) string {
	if p, ok := placeholders[classify(name)]; ok {
		return p
	}
	if !plain || len(name) > 64 || sensitiveValue(name) {
		return textPlaceholder
	}
	return name
}

func isPlaceholder(seg string) bool { return strings.HasPrefix(seg, "{") }

// sensitiveWords are looked for among the words of a field name. Being too
// broad only costs an example value, so when in doubt a word is included.
var sensitiveWords = wordSet(`
	pass pwd pw pin otp totp mfa auth authorization bearer jwt sid csrf xsrf key
	apikey nonce signature sig cvv cvc cvn card pan iban bic account acct konto
	kontonummer mail phone tel mobile mobil cell fax name firstname lastname
	surname fullname nickname user login owner street zip postal postcode city
	ssn nin birth birthday birthdate dob age gender sex personnummer pnr orgnr
	namn förnamn fornamn efternamn telefon telefonnummer epost gata postnr
	postnummer postort ort stad födelsedag fodelsedag kön ålder
	message comment note notes body meddelande kommentar anteckning
	lat lng lon latitude longitude ip salary income lön lon health diagnosis
	religion token code kod answer svar recipient mottagare avsändare`)

// sensitiveStems are looked for anywhere in a field name, for names that are
// written without a break between the words.
var sensitiveStems = []string{
	"passw", "secret", "token", "credential", "session", "email", "phone",
	"username", "address", "adress", "creditcard", "personnum", "lösen",
	"losen", "hemlig", "private", "pwd", "passc", "passph", "pincode", "pinkod",
	"apikey", "accesskey", "licensekey", "authcode", "cardn", "cardh", "kortn",
	"expiry", "personnr", "birth", "födel", "fodel", "social", "firstname",
	"lastname", "givenname", "familyname", "förnamn", "fornamn", "efternamn",
	"diagnos", "sjukdom", "inkomst", "bankgiro", "clearing",
}

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func sensitiveName(name string) bool {
	lower := strings.ToLower(name)
	for _, s := range sensitiveStems {
		if strings.Contains(lower, s) {
			return true
		}
	}
	for _, w := range splitWords(name) {
		if sensitiveWords[w] {
			return true
		}
	}
	return false
}

// splitWords splits user.firstName, user_first-name and similar into lower-case
// words.
func splitWords(name string) []string {
	var b strings.Builder
	var prev rune
	for _, r := range name {
		switch {
		case !unicode.IsLetter(r):
			b.WriteByte(' ')
		case unicode.IsUpper(r) && unicode.IsLower(prev):
			b.WriteByte(' ')
			b.WriteRune(unicode.ToLower(r))
		default:
			b.WriteRune(unicode.ToLower(r))
		}
		prev = r
	}
	return strings.Fields(b.String())
}

// sensitiveValue reports whether v looks like something about a person or a
// secret, whatever the field is called.
func sensitiveValue(v string) bool {
	if looksRandom(v) || emailRE.MatchString(v) || phoneRE.MatchString(v) {
		return true
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return true
	}
	for _, m := range personRE.FindAllStringSubmatch(v, -1) {
		month, _ := strconv.Atoi(m[1][2:4])
		day, _ := strconv.Atoi(m[1][4:6])
		// Coordination numbers have 60 added to the day.
		if month >= 1 && month <= 12 && day >= 1 && day <= 91 && luhn(m[1]+m[2]) {
			return true
		}
	}
	for _, m := range cardRE.FindAllString(v, -1) {
		if luhn(strings.NewReplacer(" ", "", "-", "").Replace(m)) {
			return true
		}
	}
	return false
}

func luhn(digits string) bool {
	sum := 0
	for i := range len(digits) {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

const maxPlainValue = 64

// storable reports whether a value of a field that is not sensitive may be
// stored as it is. Long and opaque values are not, because nothing says what
// they contain.
func storable(kind Kind, v string) bool {
	switch kind {
	case KindUUID, KindToken, KindEmail, KindFile:
		return false
	case KindURL:
		if strings.ContainsAny(v, "?#@") {
			return false
		}
	}
	return len(v) <= maxPlainValue && utf8.ValidString(v) && !sensitiveValue(v) &&
		!strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) })
}
