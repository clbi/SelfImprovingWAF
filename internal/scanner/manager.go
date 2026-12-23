package scanner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sync"
	"time"
)

// ErrScanRunning means that a full scan of the application is already running or
// about to start.
var ErrScanRunning = errors.New("scanner: a scan is already running")

// ErrNotScanned means that the Manager has no such target.
var ErrNotScanned = errors.New("scanner: the app is not scanned")

// Manager scans a set of applications: each one when it is added, then
// regularly, and again when it has been updated.
type Manager struct {
	sink  Sink
	store Store
	log   *slog.Logger

	// OnScan is called when a full scan of app starts, and again when it has
	// ended, with an error if it did not finish. Set it before SetTargets. It
	// must return quickly and be safe for concurrent use.
	OnScan func(app string, ended bool, err error)

	mu      sync.Mutex
	closed  bool
	workers map[string]*worker
}

// NewManager returns a Manager without targets. A nil logger means the default.
func NewManager(sink Sink, store Store, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{sink: sink, store: store, log: log, workers: map[string]*worker{}}
}

// SetTargets replaces the applications to scan. Unchanged ones continue
// undisturbed, so it can be called on every configuration reload. If any target
// is invalid, nothing is changed.
func (m *Manager) SetTargets(targets []Target) error {
	wanted := map[string]Target{}
	for _, t := range targets {
		if err := t.validate(); err != nil {
			return err
		}
		if _, ok := wanted[t.App]; ok {
			return fmt.Errorf("scanner: app %q is listed twice", t.App)
		}
		wanted[t.App] = t
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("scanner: manager is closed")
	}
	var stopped []*worker
	for app, w := range m.workers {
		if t, ok := wanted[app]; ok && t.equal(w.target) {
			delete(wanted, app)
			continue
		}
		w.cancel()
		stopped = append(stopped, w)
		delete(m.workers, app)
	}
	for _, w := range stopped {
		<-w.done
	}
	for app, t := range wanted {
		c, err := newClient(t)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithCancel(context.Background())
		w := &worker{
			target: t, client: c, sink: m.sink, store: m.store, log: m.log.With("app", app),
			onScan: m.OnScan, cancel: cancel, done: make(chan struct{}), deploy: make(chan struct{}, 1), request: make(chan struct{}, 1),
		}
		m.workers[app] = w
		go w.run(ctx)
	}
	return nil
}

// AppUpdated tells the Manager that a new version of app was just deployed. It
// returns at once; the application is then checked and scanned.
func (m *Manager) AppUpdated(app string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workers[app]
	if !ok {
		return ErrNotScanned
	}
	select {
	case w.deploy <- struct{}{}:
	default: // one is already waiting
	}
	return nil
}

// StartScan asks for a full scan of app now instead of at the next regular time.
// It returns at once, and the scan continues after ctx has ended. The scan has
// the same limits as any other. If the application does not answer, it is tried
// again at the next check.
func (m *Manager) StartScan(ctx context.Context, app string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workers[app]
	if !ok {
		return ErrNotScanned
	}
	return w.requestScan()
}

// Close stops all scanning and waits for it to end. What is known about the
// applications stays in the Store, so a new Manager with the same Store carries
// on from there. Close the old one first, or both will scan at the same time.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for _, w := range m.workers {
		w.cancel()
	}
	for app, w := range m.workers {
		<-w.done
		delete(m.workers, app)
	}
}

func (t Target) equal(o Target) bool {
	a, b := t.Transport, o.Transport
	t.Transport, o.Transport = nil, nil
	if !reflect.DeepEqual(t, o) {
		return false
	}
	// Comparing two values of a type such as a func would panic.
	if a != nil && b != nil && (!reflect.TypeOf(a).Comparable() || !reflect.TypeOf(b).Comparable()) {
		return false
	}
	return a == b
}

type worker struct {
	target Target
	client *client
	sink   Sink
	store  Store
	log    *slog.Logger
	onScan func(app string, ended bool, err error) // may be nil
	cancel context.CancelFunc
	done   chan struct{}
	deploy chan struct{}

	mu       sync.Mutex
	scanning bool          // a full scan is running
	request  chan struct{} // holds a value while a requested scan is waiting

	snapshot *Snapshot // only used by run
}

func (w *worker) requestScan() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.scanning || len(w.request) > 0 {
		return ErrScanRunning
	}
	w.request <- struct{}{}
	return nil
}

// setScanning marks the start or end of a full scan. A scan that starts also
// answers a request that is waiting.
func (w *worker) setScanning(scanning bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.scanning = scanning
	if scanning {
		select {
		case <-w.request:
		default:
		}
	}
}

func (w *worker) run(ctx context.Context) {
	defer close(w.done)
	defer w.client.close()
	defer w.keepRequests()
	snapshot, err := w.store.Load(w.target.App)
	if err != nil {
		w.log.Error("could not load scan state, starting over", "error", err)
	}
	w.snapshot = snapshot

	trigger := TriggerCheck
	for {
		if err := w.round(ctx, trigger); err != nil && ctx.Err() == nil {
			w.log.Warn("scan did not finish, will try again", "error", err)
		}
		// A deploy round that failed is not repeated as such, but the next
		// check still finds the differences.
		t := time.NewTimer(w.client.cfg.CheckInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-w.deploy:
			t.Stop()
			trigger = TriggerDeploy
		case <-w.request:
			t.Stop()
			trigger = TriggerCheck
			w.makeScanDue()
		case <-t.C:
			trigger = TriggerCheck
		}
	}
}

// round does what is due: a small check, and a full scan if the check found an
// update, a deploy was announced, or the last scan is too old.
func (w *worker) round(ctx context.Context, trigger Trigger) (err error) {
	if trigger == TriggerDeploy && w.snapshot != nil {
		// Announce it before the application answers, since it may be slow to start.
		if err := w.report(ctx, trigger, nil); err != nil {
			w.log.Error("could not record update", "error", err)
		}
		// Whatever happens next, a full scan is due.
		w.makeScanDue()
	}
	s, err := newSession(ctx, w.client, w.sink, w.log)
	if err != nil {
		return err
	}
	if w.snapshot != nil {
		next := w.snapshot.clone()
		changes, err := s.check(ctx, next.Pages)
		if err != nil {
			return err
		}
		if len(changes) > 0 {
			if err := w.report(ctx, trigger, changes); err != nil {
				return err
			}
			next.ScannedAt = time.Time{}
		}
		w.snapshot = next
		w.save()
		if time.Since(next.ScannedAt) < w.client.cfg.ScanInterval {
			return nil
		}
	}
	if trigger == TriggerCheck {
		trigger = TriggerScan
	}
	w.setScanning(true)
	defer w.setScanning(false)
	w.log.Info("scan started")
	if w.onScan != nil {
		w.onScan(w.target.App, false, nil)
		defer func() { w.onScan(w.target.App, true, err) }()
	}
	next, changes, err := s.scan(ctx, w.snapshot)
	if err != nil {
		return err
	}
	if len(changes) > 0 {
		if err := w.report(ctx, trigger, changes); err != nil {
			return err
		}
	}
	w.snapshot = next
	w.save()
	w.log.Info("scan finished", "addresses", len(next.Pages), "changes", len(changes))
	return nil
}

func (w *worker) report(ctx context.Context, trigger Trigger, changes []Change) error {
	return w.sink.RecordUpdate(ctx, Update{App: w.target.App, Trigger: trigger, Changes: changes, Time: time.Now()})
}

// makeScanDue makes the next round, even after a restart, do a full scan.
// Without a snapshot that already happens.
func (w *worker) makeScanDue() {
	if w.snapshot != nil {
		w.snapshot.ScannedAt = time.Time{}
		w.save()
	}
}

// keepRequests makes a full scan due after a restart, if a deploy was announced
// or a scan requested that there was no time to act on.
func (w *worker) keepRequests() {
	if len(w.deploy) > 0 || len(w.request) > 0 {
		w.makeScanDue()
	}
}

func (w *worker) save() {
	if err := w.store.Save(w.target.App, w.snapshot); err != nil {
		w.log.Error("could not save scan state", "error", err)
	}
}

func (s *Snapshot) clone() *Snapshot {
	c := &Snapshot{ScannedAt: s.ScannedAt, Pages: make(map[string]Page, len(s.Pages))}
	for p, page := range s.Pages {
		c.Pages[p] = page
	}
	return c
}
