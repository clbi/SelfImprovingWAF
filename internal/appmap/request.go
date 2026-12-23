package appmap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// DefaultMaxBody is how much of a request body is read to find its fields.
const DefaultMaxBody = 64 << 10

const (
	maxInputs = 1000
	maxDepth  = 32
	// These keep a small request from taking up lots of memory or time once it
	// is on the map.
	maxNameLength = 256
	maxSegments   = 64
)

// Problem is a reason not to trust the parsed view of a request: the app may
// read it in another way.
type Problem string

const (
	ProblemPath          Problem = "ambiguous path"
	ProblemQuery         Problem = "malformed query"
	ProblemBodyType      Problem = "unclear body type"
	ProblemBodyEncoded   Problem = "encoded body"
	ProblemBodyTooLarge  Problem = "body too large to inspect"
	ProblemBodyMalformed Problem = "malformed body"
	ProblemTooComplex    Problem = "too many or too deeply nested fields"
)

// Request is the parsed view of a request. Learning and rules both use it, so
// that they never disagree on what a request contains.
type Request struct {
	// Method is the method of the request, with HEAD given as GET.
	Method string
	// Segments is the decoded path, without a trailing slash.
	Segments []string
	// Inputs are the query, cookie and body fields. InputsFor adds the ones in
	// the path, which depend on the endpoint.
	Inputs []Input
	// MediaType is the type of the body, empty when there is no body.
	MediaType string
	// Opaque is set when there is a body of a type that has no fields to find,
	// such as an image.
	Opaque bool
	// BodySize is the size in bytes, or -1 when it is not known.
	BodySize int64
	Problems []Problem

	template []string
}

// Input is one value of one field.
type Input struct {
	Location Location
	Name     string
	Value    string
	Kind     Kind
	// Length is the length of Value in bytes, or the size of a file, whose
	// Value is empty.
	Length int
}

type requestKey struct{}

// WithRequest returns r with its parsed view attached, so that the next
// middleware does not have to parse it again.
func WithRequest(r *http.Request, req *Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), requestKey{}, req))
}

// ReadRequest parses r. It reads up to maxBody bytes of the body, or
// DefaultMaxBody if that is 0, and puts them back so that r can still be
// forwarded. A view attached with WithRequest is returned as it is.
func ReadRequest(r *http.Request, maxBody int) *Request {
	if req, ok := r.Context().Value(requestKey{}).(*Request); ok {
		return req
	}
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	req := &Request{Method: r.Method, BodySize: r.ContentLength}
	if req.Method == http.MethodHead {
		req.Method = http.MethodGet
	}
	req.parsePath(r.URL)
	if !req.parsePairs(InQuery, r.URL.RawQuery) {
		req.problem(ProblemQuery)
	}
	for _, c := range r.Cookies() {
		req.input(InCookie, templateName(c.Name, isPlainName(c.Name)), c.Value)
	}
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		req.readBody(r, maxBody)
	}
	return req
}

func (req *Request) problem(p Problem) {
	if !slices.Contains(req.Problems, p) {
		req.Problems = append(req.Problems, p)
	}
}

func (req *Request) add(in Input) {
	if len(req.Inputs) >= maxInputs || len(in.Name) > maxNameLength {
		req.problem(ProblemTooComplex)
		return
	}
	req.Inputs = append(req.Inputs, in)
}

func (req *Request) input(loc Location, name, value string) {
	req.add(Input{Location: loc, Name: name, Value: value, Kind: classify(value), Length: len(value)})
}

func isPlainName(name string) bool {
	return !strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) || strings.ContainsRune("{} ", r) })
}

func (req *Request) parsePath(u *url.URL) {
	raw := strings.TrimPrefix(u.EscapedPath(), "/")
	raw = strings.TrimSuffix(raw, "/")
	if raw == "" {
		return
	}
	parts := strings.Split(raw, "/")
	if len(parts) > maxSegments {
		req.problem(ProblemTooComplex)
	}
	for i, p := range parts {
		seg, err := url.PathUnescape(p)
		if err != nil || seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "/\\;\x00") {
			req.problem(ProblemPath)
		}
		req.Segments = append(req.Segments, seg)
		req.template = append(req.template, templateSegment(seg, i == len(parts)-1))
	}
}

// parsePairs reads a=1&b=2. It reports false when servers disagree on how to
// read the string.
func (req *Request) parsePairs(loc Location, raw string) bool {
	ok := true
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}
		if strings.Contains(pair, ";") {
			ok = false
		}
		k, v, _ := strings.Cut(pair, "=")
		name, err1 := url.QueryUnescape(k)
		value, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			ok = false
			continue
		}
		req.input(loc, templateName(name, isPlainName(name)), value)
	}
	return ok
}

func isJSON(mediaType string) bool {
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

// HasFields reports whether bodies of a type are read into fields. Others are
// opaque.
func HasFields(mediaType string) bool {
	return isJSON(mediaType) || mediaType == "application/x-www-form-urlencoded" || mediaType == "multipart/form-data"
}

func (req *Request) readBody(r *http.Request, maxBody int) {
	if r.ContentLength < 0 {
		// The size was not declared, so there may be nothing at all.
		first := bufio.NewReader(r.Body)
		_, err := first.Peek(1)
		r.Body = struct {
			io.Reader
			io.Closer
		}{first, r.Body}
		if err == io.EOF {
			req.BodySize = 0
			return
		}
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 {
		req.Opaque = true
		req.problem(ProblemBodyType)
		return
	}
	req.MediaType = mediaType
	if !HasFields(mediaType) {
		req.Opaque = true
		return
	}
	if enc := r.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		req.problem(ProblemBodyEncoded)
		return
	}
	if cs := params["charset"]; cs != "" && !strings.EqualFold(cs, "utf-8") && !strings.EqualFold(cs, "us-ascii") {
		req.problem(ProblemBodyEncoded)
		return
	}
	if r.ContentLength > int64(maxBody) {
		req.problem(ProblemBodyTooLarge)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(maxBody)+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
	if err != nil {
		req.problem(ProblemBodyMalformed)
		return
	}
	if len(body) > maxBody {
		req.problem(ProblemBodyTooLarge)
		return
	}
	req.BodySize = int64(len(body))
	if len(body) == 0 {
		return
	}
	switch {
	case isJSON(mediaType):
		err = req.parseJSON(body)
	case mediaType == "multipart/form-data":
		err = req.parseMultipart(body, params["boundary"])
	case !req.parsePairs(InForm, string(body)):
		err = errMalformed
	}
	if err != nil {
		req.problem(ProblemBodyMalformed)
	}
}

var errMalformed = errors.New("malformed body")

func (req *Request) parseMultipart(body []byte, boundary string) error {
	if boundary == "" {
		return errMalformed
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		// NextRawPart leaves quoted-printable as it is. Apps differ on whether
		// they decode it, so parts that use it count as malformed.
		p, err := mr.NextRawPart()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		data, err := io.ReadAll(p)
		if err != nil {
			return err
		}
		if p.FormName() == "" || p.Header.Get("Content-Transfer-Encoding") != "" {
			return errMalformed
		}
		name := templateName(p.FormName(), isPlainName(p.FormName()))
		if p.FileName() != "" {
			req.add(Input{Location: InForm, Name: name, Kind: KindFile, Length: len(data)})
			continue
		}
		req.input(InForm, name, string(data))
	}
}

func (req *Request) parseJSON(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := req.walkJSON(dec, "", 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errMalformed
	}
	return nil
}

// walkJSON reads one value token by token rather than into a map, so that a key
// that is given twice shows up twice.
func (req *Request) walkJSON(dec *json.Decoder, name string, depth int) error {
	if depth > maxDepth || len(req.Inputs) >= maxInputs {
		req.problem(ProblemTooComplex)
		return errMalformed
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	leaf := name
	if leaf == "" {
		leaf = "$"
	}
	switch v := tok.(type) {
	case json.Delim:
		child := leaf + "[]"
		empty := true
		for ; dec.More(); empty = false {
			if v == '{' {
				key, err := dec.Token()
				if err != nil {
					return err
				}
				child = jsonName(name, key.(string))
			}
			if err := req.walkJSON(dec, child, depth+1); err != nil {
				return err
			}
		}
		if empty {
			if v == '[' {
				leaf = child
			}
			req.add(Input{Location: InJSON, Name: leaf, Kind: KindEmpty})
		}
		_, err := dec.Token()
		return err
	case nil:
		req.add(Input{Location: InJSON, Name: leaf, Kind: KindNull})
	case bool:
		req.input(InJSON, leaf, strconv.FormatBool(v))
	case json.Number:
		in := Input{Location: InJSON, Name: leaf, Value: v.String(), Kind: KindDecimal, Length: len(v)}
		if classify(in.Value) == KindInteger {
			in.Kind = KindInteger
		}
		req.add(in)
	case string:
		req.input(InJSON, leaf, v)
	}
	return nil
}

func jsonName(parent, key string) string {
	key = templateName(key, isPlainName(key))
	if strings.ContainsAny(key, `.[]"`) || strings.HasPrefix(key, "$") {
		key = strconv.Quote(key)
	}
	if parent == "" {
		return key
	}
	return parent + "." + key
}

// InputsFor returns all inputs of the request, with those in the path read
// according to the template of e.
func (req *Request) InputsFor(e *Endpoint) []Input {
	var in []Input
	for i, seg := range splitTemplate(e.Path) {
		if isPlaceholder(seg) && !strings.HasPrefix(seg, filePlaceholder) && i < len(req.Segments) {
			v := req.Segments[i]
			in = append(in, Input{InPath, strconv.Itoa(i + 1), v, classify(v), len(v)})
		}
	}
	return append(in, req.Inputs...)
}

func splitTemplate(path string) []string {
	if path = strings.Trim(path, "/"); path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

func joinTemplate(segs []string) string { return "/" + strings.Join(segs, "/") }

// Matcher finds the endpoint that a request belongs to.
type Matcher struct {
	exact map[string]*Endpoint
	// named are the endpoints whose template has a {name}, which stands for
	// any segment.
	named []*Endpoint
}

// Matcher returns a Matcher for the endpoints of m.
func (m *Map) Matcher() *Matcher {
	mt := &Matcher{exact: map[string]*Endpoint{}}
	for _, e := range m.Endpoints {
		mt.add(e)
	}
	return mt
}

func endpointKey(method, path string) string { return method + " " + path }

func (mt *Matcher) add(e *Endpoint) {
	mt.exact[endpointKey(e.Method, e.Path)] = e
	if slices.Contains(splitTemplate(e.Path), namePlaceholder) {
		mt.named = append(mt.named, e)
	}
}

func (mt *Matcher) remove(e *Endpoint) {
	delete(mt.exact, endpointKey(e.Method, e.Path))
	mt.named = slices.DeleteFunc(mt.named, func(o *Endpoint) bool { return o == e })
}

// Match returns the endpoint for req, or nil if it is not on the map.
func (mt *Matcher) Match(req *Request) *Endpoint {
	return mt.find(req.Method, req.template)
}

// find prefers an exact template, then the one with the fewest {name}.
func (mt *Matcher) find(method string, segs []string) *Endpoint {
	if e := mt.exact[endpointKey(method, joinTemplate(segs))]; e != nil {
		return e
	}
	var best *Endpoint
	bestNames := len(segs) + 1
	for _, e := range mt.named {
		if e.Method != method {
			continue
		}
		if n := namesNeeded(splitTemplate(e.Path), segs); n >= 0 && n < bestNames {
			best, bestNames = e, n
		}
	}
	return best
}

// namesNeeded returns how many {name} in tmpl it takes to cover segs, or -1.
func namesNeeded(tmpl, segs []string) int {
	if len(tmpl) != len(segs) {
		return -1
	}
	n := 0
	for i, t := range tmpl {
		switch {
		case t == segs[i]:
		case t == namePlaceholder && !strings.HasPrefix(segs[i], filePlaceholder):
			n++
		default:
			return -1
		}
	}
	return n
}
