package provider

import (
	"context"
	"strings"
	"sync"
	stdAtomic "sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/errgroup"
)

var (
	healthChecksSuspended stdAtomic.Bool

	healthCheckSuspendMu sync.Mutex
	periodicEpochCtx     context.Context
	periodicEpochCancel  context.CancelFunc
	suspendChangedCh     = make(chan struct{})
)

func init() {
	periodicEpochCtx, periodicEpochCancel = context.WithCancel(context.Background())
}

// SetHealthChecksSuspended suspends or resumes automatic periodic background
// HealthCheck timers across all providers at 0 Hz while suspended, immediately
// canceling any in-flight periodic background checks without affecting explicit
// manual HealthCheck calls from API/UI.
func SetHealthChecksSuspended(suspended bool) {
	healthCheckSuspendMu.Lock()
	prev := healthChecksSuspended.Swap(suspended)
	if suspended {
		if periodicEpochCancel != nil {
			periodicEpochCancel()
		}
	} else if prev {
		periodicEpochCtx, periodicEpochCancel = context.WithCancel(context.Background())
	}
	if prev != suspended {
		close(suspendChangedCh)
		suspendChangedCh = make(chan struct{})
	}
	healthCheckSuspendMu.Unlock()
}

// HealthChecksSuspended reports whether periodic background provider health
// checks are currently suspended (e.g. during mobile/desktop Doze or sleep).
func HealthChecksSuspended() bool {
	return healthChecksSuspended.Load()
}

func currentSuspendState() (suspended bool, epochCtx context.Context, changed <-chan struct{}) {
	healthCheckSuspendMu.Lock()
	suspended = healthChecksSuspended.Load()
	epochCtx = periodicEpochCtx
	changed = suspendChangedCh
	healthCheckSuspendMu.Unlock()
	return
}

type HealthCheckOption struct {
	URL      string
	Interval uint
}

type extraOption struct {
	expectedStatus utils.IntRanges[uint16]
	filters        map[string]struct{}
}

type HealthCheck struct {
	ctx              context.Context
	ctxCancel        context.CancelFunc
	url              string
	extra            map[string]*extraOption
	mu               sync.Mutex
	proxies          []C.Proxy
	interval         time.Duration
	lazy             bool
	expectedStatus   utils.IntRanges[uint16]
	lastTouch        atomic.TypedValue[time.Time]
	singleDo         *singledo.Single[struct{}]
	periodicSingleDo *singledo.Single[struct{}]
	timeout          time.Duration
}

func (hc *HealthCheck) process() {
	if hc.interval <= 0 {
		return
	}
	var (
		ticker        *time.Ticker
		tickerRunning bool
	)
	stopTicker := func() {
		if ticker != nil && tickerRunning {
			ticker.Stop()
			tickerRunning = false
		}
	}
	startTicker := func() {
		if ticker == nil {
			ticker = time.NewTicker(hc.interval)
			tickerRunning = true
			return
		}
		if !tickerRunning {
			ticker.Reset(hc.interval)
			tickerRunning = true
		}
	}
	defer func() {
		if ticker != nil {
			ticker.Stop()
		}
	}()

	if !HealthChecksSuspended() {
		startTicker()
		go hc.periodicCheck()
	}

	for {
		suspended, _, changedCh := currentSuspendState()
		if suspended {
			// True 0 Hz while suspended: stop the Go runtime ticker completely
			// and park until resumed or closed.
			stopTicker()
			select {
			case <-changedCh:
				continue
			case <-hc.ctx.Done():
				return
			}
		}

		startTicker()
		select {
		case <-ticker.C:
			if HealthChecksSuspended() {
				stopTicker()
				continue
			}
			lastTouch := hc.lastTouch.Load()
			since := time.Since(lastTouch)
			if !hc.lazy || since < hc.interval {
				hc.periodicCheck()
			} else {
				log.Debugln("Skip once health check because we are lazy")
			}
		case <-changedCh:
			if HealthChecksSuspended() {
				stopTicker()
			}
		case <-hc.ctx.Done():
			return
		}
	}
}

func (hc *HealthCheck) setProxies(proxies []C.Proxy) {
	hc.mu.Lock()
	hc.proxies = proxies
	hc.mu.Unlock()
}

func (hc *HealthCheck) registerHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	url = strings.TrimSpace(url)
	if len(url) == 0 || url == hc.url {
		log.Debugln("ignore invalid health check url: %s", url)
		return
	}

	hc.mu.Lock()
	defer hc.mu.Unlock()

	// if the provider has not set up health checks, then modify it to be the same as the group's interval
	if hc.interval == 0 {
		hc.interval = time.Duration(interval) * time.Second
	}

	if hc.extra == nil {
		hc.extra = make(map[string]*extraOption)
	}

	// prioritize the use of previously registered configurations, especially those from provider
	if _, ok := hc.extra[url]; ok {
		// provider default health check does not set filter
		if url != hc.url && len(filter) != 0 {
			splitAndAddFiltersToExtra(filter, hc.extra[url])
		}

		log.Debugln("health check url: %s exists", url)
		return
	}

	option := &extraOption{filters: map[string]struct{}{}, expectedStatus: expectedStatus}
	splitAndAddFiltersToExtra(filter, option)
	hc.extra[url] = option
}

func splitAndAddFiltersToExtra(filter string, option *extraOption) {
	filter = strings.TrimSpace(filter)
	if len(filter) != 0 {
		for _, regex := range strings.Split(filter, "`") {
			regex = strings.TrimSpace(regex)
			if len(regex) != 0 {
				option.filters[regex] = struct{}{}
			}
		}
	}
}

func (hc *HealthCheck) auto() bool {
	return hc.interval != 0
}

func (hc *HealthCheck) touch() {
	hc.lastTouch.Store(time.Now())
}

func (hc *HealthCheck) check() {
	hc.runCheck(hc.ctx, hc.singleDo, false)
}

func (hc *HealthCheck) periodicCheck() {
	suspended, epochCtx, _ := currentSuspendState()
	if suspended || epochCtx == nil || epochCtx.Err() != nil {
		return
	}
	baseCtx, cancel := mergeCancelContexts(hc.ctx, epochCtx)
	defer cancel()

	single := hc.periodicSingleDo
	if single == nil {
		single = hc.singleDo
	}
	hc.runCheck(baseCtx, single, true)
}

func mergeCancelContexts(primary, secondary context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(primary)
	stop := context.AfterFunc(secondary, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (hc *HealthCheck) runCheck(baseCtx context.Context, single *singledo.Single[struct{}], periodic bool) {
	if periodic && HealthChecksSuspended() {
		return
	}
	// Provider refresh publishes a new immutable slice while checks may still
	// be in flight. Use one snapshot for the whole check; never hold the lock
	// across network requests or errgroup admission.
	hc.mu.Lock()
	proxies := hc.proxies
	extraCopy := make(map[string]*extraOption, len(hc.extra))
	for k, v := range hc.extra {
		extraCopy[k] = v
	}
	hc.mu.Unlock()
	if len(proxies) == 0 {
		return
	}

	_, _, _ = single.Do(func() (struct{}, error) {
		if periodic && (HealthChecksSuspended() || baseCtx.Err() != nil) {
			single.Reset()
			return struct{}{}, nil
		}
		id := utils.NewUUIDV4().String()
		log.Debugln("Start New Health Checking {%s}", id)
		b := new(errgroup.Group)
		b.SetLimit(10)

		// execute default health check
		option := &extraOption{filters: nil, expectedStatus: hc.expectedStatus}
		hc.executeWithContext(baseCtx, b, proxies, hc.url, id, option)

		// execute extra health check
		if len(extraCopy) != 0 {
			for url, option := range extraCopy {
				hc.executeWithContext(baseCtx, b, proxies, url, id, option)
			}
		}
		_ = b.Wait()
		if periodic && (HealthChecksSuspended() || baseCtx.Err() != nil) {
			single.Reset()
		}
		log.Debugln("Finish A Health Checking {%s}", id)
		return struct{}{}, nil
	})
}

func (hc *HealthCheck) execute(b *errgroup.Group, proxies []C.Proxy, url, uid string, option *extraOption) {
	hc.executeWithContext(hc.ctx, b, proxies, url, uid, option)
}

func (hc *HealthCheck) executeWithContext(baseCtx context.Context, b *errgroup.Group, proxies []C.Proxy, url, uid string, option *extraOption) {
	url = strings.TrimSpace(url)
	if len(url) == 0 {
		log.Debugln("Health Check has been skipped due to testUrl is empty, {%s}", uid)
		return
	}
	if baseCtx.Err() != nil {
		return
	}

	var filterReg *regexp2.Regexp
	var expectedStatus utils.IntRanges[uint16]
	if option != nil {
		expectedStatus = option.expectedStatus
		if len(option.filters) != 0 {
			filters := make([]string, 0, len(option.filters))
			for filter := range option.filters {
				filters = append(filters, filter)
			}

			filterReg = regexp2.MustCompile(strings.Join(filters, "|"), regexp2.None)
		}
	}

	for _, proxy := range proxies {
		if baseCtx.Err() != nil {
			return
		}
		// skip proxies that do not require health check
		if filterReg != nil {
			if match, _ := filterReg.MatchString(proxy.Name()); !match {
				continue
			}
		}

		p := proxy
		b.Go(func() error {
			if baseCtx.Err() != nil {
				return nil
			}
			ctx, cancel := context.WithTimeout(baseCtx, hc.timeout)
			defer cancel()
			log.Debugln("Health Checking, proxy: %s, url: %s, id: {%s}", p.Name(), url, uid)
			_, _ = p.URLTest(ctx, url, expectedStatus)
			log.Debugln("Health Checked, proxy: %s, url: %s, alive: %t, delay: %d ms uid: {%s}", p.Name(), url, p.AliveForTestUrl(url), p.LastDelayForTestUrl(url), uid)
			return nil
		})
	}
}

func (hc *HealthCheck) close() {
	hc.ctxCancel()
}

func NewHealthCheck(proxies []C.Proxy, url string, timeout uint, interval uint, lazy bool, expectedStatus utils.IntRanges[uint16]) *HealthCheck {
	if url == "" {
		expectedStatus = nil
		interval = 0
	}
	if timeout == 0 {
		timeout = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())

	return &HealthCheck{
		ctx:              ctx,
		ctxCancel:        cancel,
		proxies:          proxies,
		url:              url,
		timeout:          time.Duration(timeout) * time.Millisecond,
		extra:            map[string]*extraOption{},
		interval:         time.Duration(interval) * time.Second,
		lazy:             lazy,
		expectedStatus:   expectedStatus,
		singleDo:         singledo.NewSingle[struct{}](time.Second),
		periodicSingleDo: singledo.NewSingle[struct{}](time.Second),
	}
}
