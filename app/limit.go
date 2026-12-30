package app

import (
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// limits is how often somebody may try to sign in within a quarter of an hour.
type limits struct {
	perIP      int
	perPair    int // the same address for the same account
	perAccount int // from everywhere

	mailsPerIP, mailsPerAddress int
}

// perAccount is much higher than perPair, so somebody else cannot easily lock the owner out.
var usualLimits = limits{perIP: 100, perPair: 10, perAccount: 200, mailsPerIP: 20, mailsPerAddress: 3}

// mayTry counts an attempt to sign in. It stops at the first limit, so an address that is over its own limit
// no longer counts against the account.
func (a *App) mayTry(r *http.Request, email string) bool {
	from := a.network(r)
	return a.tries.allow("login from "+from, a.limits.perIP) &&
		a.tries.allow("login from "+from+" to "+email, a.limits.perPair) &&
		a.tries.allow("login to "+email, a.limits.perAccount)
}

// mayMail counts an e-mail that somebody asks for.
func (a *App) mayMail(r *http.Request, email string) bool {
	return a.tries.allow("mail from "+a.network(r), a.limits.mailsPerIP) && a.tries.allow("mail to "+email, a.limits.mailsPerAddress)
}

// network is what the limits count as one: an IPv4 address, or a /64 of IPv6, which one customer usually has.
func (a *App) network(r *http.Request) string {
	ip := a.clientIP(r)
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip.String()
}

// A counter counts in memory. It begins anew with the program. If several servers run at the same time,
// count in the database instead.
type counter struct {
	mu    sync.Mutex
	since time.Time
	count map[string]int
}

func (c *counter) allow(key string, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	// The second condition keeps the memory small if very many addresses attack.
	if time.Since(c.since) > 15*time.Minute || len(c.count) > 100_000 {
		c.since, c.count = time.Now(), map[string]int{}
	}
	c.count[key]++
	return c.count[key] <= limit
}

// clientIP returns the address of the browser. Behind a proxy, every connection comes from the proxy, and
// X-Forwarded-For has the address. Anybody can write that header, and each proxy adds what it saw at the end.
// So this reads it from the right, and believes only the proxies in Config.
func (a *App) clientIP(r *http.Request) netip.Addr {
	from, _ := netip.ParseAddrPort(r.RemoteAddr)
	ip := from.Addr().Unmap()
	trusted := func(ip netip.Addr) bool {
		return slices.ContainsFunc(a.Proxies, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	header := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if header != "" && len(a.Proxies) == 0 {
		a.proxyHint.Do(func() {
			slog.Warn("a request has X-Forwarded-For, and TRUSTED_PROXY is not set: if a proxy is in front, all users share one login limit")
		})
	}
	hops := strings.Split(header, ",")
	for i := len(hops) - 1; i >= 0 && trusted(ip); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = next.Unmap().WithZone("")
	}
	return ip
}
