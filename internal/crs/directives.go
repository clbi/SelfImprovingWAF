package crs

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
)

const (
	ruleBodyParse = 200002
	ruleMultipart = 200003
	// IDs from here are ours. The Core Rule Set reserves 900000 to 999999.
	ruleExclusions = 10000
)

// directives renders the engine setup that is loaded before the Core Rule Set. The body rules
// follow Coraza's recommended configuration.
func (c Config) directives() string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	engine := "On"
	if c.Mode == ModeDetect {
		engine = "DetectionOnly"
	}
	line("SecRuleEngine %s", engine)
	line("SecAuditEngine Off")

	line("SecRequestBodyAccess On")
	line("SecRequestBodyLimit %d", c.RequestBodyLimit)
	line("SecRequestBodyInMemoryLimit %d", c.RequestBodyInMemoryLimit)
	line("SecRequestBodyLimitAction Reject")
	line(`SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"`)
	line(`SecRule REQUEST_HEADERS:Content-Type "^application/(?:[a-z0-9.-]+\+)?json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"`)
	line(`SecRule REQBODY_ERROR "!@eq 0" "id:%d,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body',severity:CRITICAL"`, ruleBodyParse)
	line(`SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:%d,phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation',severity:CRITICAL"`, ruleMultipart)

	if c.InspectResponses {
		line("SecResponseBodyAccess On")
		line("SecResponseBodyMimeType text/plain text/html text/xml")
		line("SecResponseBodyLimit %d", c.ResponseBodyLimit)
		line("SecResponseBodyLimitAction ProcessPartial")
	} else {
		line("SecResponseBodyAccess Off")
		line(`SecAction "id:900500,phase:1,pass,nolog,setvar:tx.crs_skip_response_analysis=1"`)
	}

	line(`SecDefaultAction "phase:1,log,noauditlog,pass"`)
	line(`SecDefaultAction "phase:2,log,noauditlog,pass"`)
	line(`SecAction "id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=%d"`, c.ParanoiaLevel)
	line(`SecAction "id:900110,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d"`,
		c.InboundThreshold, c.OutboundThreshold)
	line(`SecAction "id:900200,phase:1,pass,nolog,setvar:'tx.allowed_methods=%s'"`, strings.Join(c.AllowedMethods, " "))
	types := append(append([]string{}, defaultContentTypes...), c.ExtraContentTypes...)
	line(`SecAction "id:900220,phase:1,pass,nolog,setvar:'tx.allowed_request_content_type=|%s|'"`, strings.Join(types, "| |"))
	// The LTS releases leave XML attribute values uninspected unless asked (GHSA-6jp8-c2w2-x7wr).
	line(`SecAction "id:900510,phase:1,pass,nolog,setvar:tx.crs_xml_attr_inspect=1"`)
	// The version of the setup file, without which the rule set refuses every request.
	line(`SecAction "id:900990,phase:1,pass,nolog,setvar:tx.crs_setup_version=4250"`)

	for i, e := range c.Exclusions {
		line("%s", e.directive(ruleExclusions+i))
	}
	return b.String()
}

func (e Exclusion) directive(id int) string {
	if len(e.Bodies) > 0 {
		return e.bodyDirective(id)
	}
	var ctl []string
	removeTargets := func(from string) {
		for _, p := range e.Params {
			for _, collection := range []string{"ARGS", "ARGS_GET", "ARGS_POST"} {
				ctl = append(ctl, fmt.Sprintf("ctl:%s;%s:%s", from, collection, p))
			}
		}
	}
	for _, rule := range e.Rules {
		if len(e.Params) == 0 {
			ctl = append(ctl, fmt.Sprintf("ctl:ruleRemoveById=%d", rule))
		}
		removeTargets(fmt.Sprintf("ruleRemoveTargetById=%d", rule))
	}
	if len(e.Rules) == 0 {
		removeTargets("ruleRemoveTargetByTag=OWASP_CRS") // every detection rule has this tag
	}
	actions := fmt.Sprintf("id:%d,phase:1,pass,nolog,t:none,%s", id, strings.Join(ctl, ","))
	path := e.pathPattern()
	if path == "" {
		return fmt.Sprintf(`SecAction "%s"`, strings.Replace(actions, "t:none,", "", 1))
	}
	// Normalised, so that /excluded/../login is not treated as being under /excluded.
	actions = strings.Replace(actions, "t:none", "t:none,t:urlDecodeUni,t:normalizePathWin", 1)
	return fmt.Sprintf(`SecRule REQUEST_FILENAME "@rx %s" "%s"`, path, actions)
}

// pathPattern matches Path and everything below it. It is empty for the whole app.
func (e Exclusion) pathPattern() string {
	path := strings.TrimSuffix(e.Path, "/")
	if path == "" {
		return ""
	}
	return "^" + regexp.QuoteMeta(path) + "(?:/|$)"
}

// bodyDirective leaves the body out when the request has one content type and it is one of Bodies.
func (e Exclusion) bodyDirective(id int) string {
	types := make([]string, len(e.Bodies))
	for i, t := range e.Bodies {
		types[i] = regexp.QuoteMeta(t)
	}
	return fmt.Sprintf(`SecRule REQUEST_FILENAME "@rx %s" "id:%d,phase:1,pass,nolog,t:none,t:urlDecodeUni,t:normalizePathWin,chain"
SecRule &REQUEST_HEADERS:Content-Type "@eq 1" "t:none,chain"
SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:%s)\s*(?:;|$)" "t:none,t:lowercase,ctl:requestBodyAccess=Off"`,
		cmp.Or(e.pathPattern(), "^"), id, strings.Join(types, "|"))
}
