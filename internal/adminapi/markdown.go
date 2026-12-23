package adminapi

import (
	"mime"
	"strconv"
	"strings"
)

// prefersMarkdown reports whether Accept ranks text/markdown at least as high
// as JSON. JSON is the default.
func prefersMarkdown(accept []string) bool {
	var markdown, json float64
	for part := range strings.SplitSeq(strings.Join(accept, ","), ",") {
		mediaType, params, err := mime.ParseMediaType(part)
		if err != nil {
			continue
		}
		q := 1.0
		if v, ok := params["q"]; ok {
			if q, err = strconv.ParseFloat(v, 64); err != nil {
				continue
			}
		}
		switch mediaType {
		case "text/markdown":
			markdown = q
		case "application/json":
			json = q
		}
	}
	return markdown > 0 && markdown >= json
}
