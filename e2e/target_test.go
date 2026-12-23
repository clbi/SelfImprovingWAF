//go:build e2e

package e2e

import "testing"

// target is the app that the WAF is tested in front of. To test another app,
// describe it in a file of its own and change this line.
var target = juiceShop

// app is everything the test needs to know about a protected app.
type app struct {
	// Image is the container image. Update is a newer version of it, for
	// testing what happens when the app is updated.
	Image, Update string
	// Port is what the app listens on in its container.
	Port int
	// Ready is a path that answers 200 when the app has started.
	Ready string
	// Visit does what an ordinary visitor does, using most of the app. It
	// reports every answer that is not the expected one. Each visitor has an
	// address of their own, and n differs between them.
	Visit func(t *testing.T, v *visitor, n int)
	// Found are paths that the scanner must find.
	Found []string
}
