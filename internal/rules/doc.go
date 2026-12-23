// Package rules turns the map of an app into rules a person can understand,
// tests them against stored and live traffic, and enforces them.
//
// The package declares the interfaces it needs (Parser, MapSource,
// ExampleSource and FindingSource) and knows nothing about how they are
// implemented. Terms such as map, proposal, replay and pause are defined in
// CONTEXT.md.
//
// # Life of a rule
//
// Sync reads the map and the findings and creates proposals. A proposal runs
// in shadow: it is evaluated on live traffic and logs what it would have
// blocked. It is enforced once a person approves it, or, for an app in auto
// mode, once enough evidence has gathered. When the map later disagrees with
// an enforced rule, the difference is kept as a pending change on that rule,
// and the enforced condition stays as it was until the change is approved.
//
// A change that lets more through is never applied without approval. Changes
// are always measured against the condition that was last enforced, also while
// a rule is paused, so a pause cannot be used to loosen a rule unnoticed.
//
// # Reloading
//
// A Store holds the rules and lives as long as the process. An Engine is built
// from one configuration and can be replaced at any time; the old and the new
// engine may overlap, since both work on the same Store.
package rules
