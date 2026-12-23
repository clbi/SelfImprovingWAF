// Package web holds the ordinary web server features: static files, response
// compression, redirects and header changes.
//
// Static is an http.Handler. The others are middleware that wrap a handler:
//
//	handler = headers.Wrap(redirects.Wrap(compress.Wrap(waf(proxy))))
//
// Compress must be outside anything that inspects response bodies, so that the
// inspection sees them uncompressed. All types are safe for concurrent use.
package web
