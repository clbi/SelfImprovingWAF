package scanner

import (
	"bytes"
	"path"
	"strings"
)

// wordlist holds common addresses that are often not linked from anywhere. It
// must not contain addresses where a GET is likely to change something, such as
// installers and cron endpoints.
var wordlist = []struct {
	kind  Kind
	paths string
}{
	{KindAdmin, `/admin /admin/ /admin/login /administrator /administration /adminpanel /admin-panel /backend
		/backoffice /cms /console /control /controlpanel /cp /dashboard /manage /management /manager /manager/html
		/moderator /panel /staff /superadmin /system /webadmin /wp-admin/ /phpmyadmin/ /pma/ /adminer.php /admin.php
		/django-admin/ /rails/info /horizon /telescope /nova /grafana /kibana /jenkins`},
	{KindLogin, `/login /login.php /signin /sign-in /auth /auth/login /account /account/login /accounts/login/
		/user/login /users/sign_in /register /signup /wp-login.php /sso /oauth/authorize`},
	{KindAPI, `/api /api/ /api/v1 /api/v2 /api/docs /api-docs /docs /swagger /swagger-ui/ /swagger-ui.html
		/swagger.json /swagger/v1/swagger.json /openapi.json /api/openapi.json /v2/api-docs /v3/api-docs /redoc
		/graphql /graphiql /rest /wp-json/ /.well-known/openid-configuration`},
	{KindExposed, `/.env /.env.local /.git/HEAD /.git/config /.svn/entries /.hg/requires /.DS_Store /.htaccess
		/.htpasswd /.aws/credentials /config.json /config.php.bak /wp-config.php.bak /web.config /backup.zip
		/backup.tar.gz /backup.sql /dump.sql /database.sql /db.sqlite3 /phpinfo.php /info.php /server-status
		/server-info /actuator /actuator/env /actuator/health /debug/pprof/ /debug/vars /_profiler/ /metrics
		/error.log /debug.log /composer.json /package.json /Dockerfile /docker-compose.yml`},
	{KindPage, `/health /healthz /status /version /search /upload /uploads/ /files/ /profile /settings /help
		/about /contact /test /dev /staging /beta /old /.well-known/security.txt`},
}

var wordlistKinds = func() map[string]Kind {
	m := map[string]Kind{}
	for _, group := range wordlist {
		for _, p := range strings.Fields(group.paths) {
			m[p] = group.kind
		}
	}
	return m
}()

// guessKind classifies an address that may or may not be in the wordlist.
func guessKind(p string) Kind {
	if k, ok := wordlistKinds[p]; ok {
		return k
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
		".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3", ".pdf", ".zip", ".gz":
		return KindAsset
	}
	for _, segment := range strings.Split(strings.ToLower(p), "/") {
		switch segment {
		case "admin", "administrator", "wp-admin", "backoffice":
			return KindAdmin
		case "login", "signin", "sign-in", "signup", "register":
			return KindLogin
		case "api", "graphql", "rest":
			return KindAPI
		}
	}
	return KindPage
}

// sensitiveExtensions belong to files that are rarely meant for visitors:
// backups, databases, keys and logs.
var sensitiveExtensions = map[string]bool{
	".bak": true, ".backup": true, ".old": true, ".orig": true, ".swp": true,
	".sql": true, ".dump": true, ".db": true, ".sqlite": true, ".sqlite3": true, ".mdb": true,
	".kdb": true, ".kdbx": true, ".key": true, ".pem": true, ".ppk": true, ".pfx": true, ".p12": true,
	".jks": true, ".keystore": true, ".env": true, ".log": true,
}

// kindOf classifies an address that has been visited, which says more than the
// address alone.
func kindOf(r *response, d document) Kind {
	kind := guessKind(r.path)
	ok := r.status >= 200 && r.status < 300
	switch {
	case kind == KindExposed && !ok:
		return KindPage // the application already refuses to show it
	case kind == KindExposed || !ok:
		return kind
	case isListing(r, d):
		return KindListing
	case strings.HasSuffix(r.mediaType, "html"):
		return kind // a page about a file, or a single-page app, but not the file
	case sensitiveExtensions[strings.ToLower(path.Ext(r.path))], strings.HasSuffix(r.path, "~"):
		return KindExposed
	}
	return kind
}

// isListing recognizes the directory listings of common servers: Apache, nginx,
// Express, Python, Tomcat, Jetty, IIS and Go. /.well-known is meant to be read
// by anyone.
func isListing(r *response, d document) bool {
	if !strings.HasSuffix(r.mediaType, "html") || strings.HasPrefix(r.path, "/.well-known") {
		return false
	}
	title := strings.ToLower(d.title)
	for _, prefix := range []string{"index of", "directory listing for", "listing directory", "directory:"} {
		rest, ok := strings.CutPrefix(title, prefix)
		if rest = strings.TrimLeft(rest, " ["); ok && strings.HasPrefix(rest, "/") {
			return true
		}
	}
	if bytes.Contains(r.body, []byte("[To Parent Directory]")) { // IIS
		return true
	}
	// Go's file server gives no title, only links.
	body := bytes.TrimSpace(r.body)
	body = bytes.TrimPrefix(body, []byte("<!doctype html>\n"))
	body = bytes.TrimPrefix(body, []byte("<meta name=\"viewport\" content=\"width=device-width\">\n"))
	return bytes.HasPrefix(body, []byte("<pre>\n")) && bytes.HasSuffix(body, []byte("</pre>"))
}

// actionParts match anywhere in a path segment, as in deleteUser.
var actionParts = []string{"logout", "signout", "logoff", "delete", "remove", "destroy", "unsubscribe", "shutdown", "uninstall"}

// actionWords match whole words, since they are often parts of harmless ones.
var actionWords = map[string]bool{
	"cancel": true, "reset": true, "purge": true, "restart": true, "reboot": true, "install": true, "setup": true,
	"confirm": true, "approve": true, "reject": true, "activate": true, "deactivate": true, "enable": true,
	"disable": true, "drop": true, "clear": true, "flush": true, "revoke": true, "run": true, "execute": true,
	"exec": true, "trigger": true, "cron": true, "vote": true, "buy": true, "add": true, "create": true,
	"update": true, "upgrade": true, "send": true, "migrate": true, "restore": true,
}

// looksLikeAction reports whether a GET of p might change something, in an
// application that does not keep GET free from side effects.
func looksLikeAction(p string) bool {
	p = strings.ToLower(p)
	joined := strings.NewReplacer("-", "", "_", "").Replace(p)
	for _, part := range actionParts {
		if strings.Contains(joined, part) {
			return true
		}
	}
	for _, word := range strings.FieldsFunc(p, func(r rune) bool { return r < 'a' || r > 'z' }) {
		if actionWords[word] {
			return true
		}
	}
	return false
}
