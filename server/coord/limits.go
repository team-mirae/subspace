// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/team-mirae/subspace/server/ratelimit"
)

// Rate limits on node API calls that sign something or commit to the store
// (finding #13), per node id, and on unauthenticated enrollment starts, per
// client address (#20). All in memory: a restart resets them.
type limitClass int

const (
	limitRenew limitClass = iota
	limitHostCert
	limitServiceCert
	limitSSHCert
	limitEnrollStart
	limitSyncMap
	limitSyncChange
	limitRelaySync
	numLimits
)

// limitSpec is one class's bucket: burst calls at once, then one more per
// every.
var limitSpecs = [numLimits]struct {
	every time.Duration
	burst int
}{
	limitRenew:       {time.Hour, 3},         // renewals are also refused when not due
	limitHostCert:    {10 * time.Minute, 10}, // on daemon start and sshd changes
	limitServiceCert: {5 * time.Minute, 10},  // per service, weekly
	limitSSHCert:     {2 * time.Second, 30},  // interactive logins and scripts
	limitEnrollStart: {time.Minute, 10},      // per client address
	limitSyncMap:     {3 * time.Second, 30},  // network maps sent to one node; paced, never refused
	// Changes to what a node reports about itself (endpoints, ports,
	// observations): each one re-sends every node's map. Past the burst a
	// change is held back until the node's next sync, never refused.
	limitSyncChange: {30 * time.Second, 20},
	limitRelaySync:  {2 * time.Second, 30}, // a relay long-polls about once a minute
}

const limitMaxKeys = 20000

type limits struct {
	once sync.Once
	l    [numLimits]*ratelimit.Limiter
}

// take takes a token from class for key. When there is none, wait is how
// long until the next one.
func (c *Coordinator) take(class limitClass, key string) (ok bool, wait time.Duration) {
	c.limits.once.Do(func() {
		for i, s := range limitSpecs {
			c.limits.l[i] = ratelimit.New(s.every, s.burst, limitMaxKeys)
		}
	})
	return c.limits.l[class].Allow(key, c.Now())
}

// allow takes a token from class for key. When there is none it answers
// 429 with Retry-After and returns false.
func (c *Coordinator) allow(w http.ResponseWriter, class limitClass, key string) bool {
	ok, wait := c.take(class, key)
	if !ok {
		secs := int(math.Ceil(wait.Seconds()))
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		apiErr(w, http.StatusTooManyRequests, fmt.Errorf("too many requests; try again in %ds", secs))
	}
	return ok
}
