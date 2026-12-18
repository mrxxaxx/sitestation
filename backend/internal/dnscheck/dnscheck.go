// Package dnscheck 包一层 DNS 服务商插件：添加验证记录后，直接问域名的权威服务器，等记录生效再返回。
//
// certmagic 在指定了检查用的 DNS 时只问这些递归 DNS，它们会缓存“记录不存在”（否定缓存，常见 30 分钟），
// 记录刚加上就去查的话，之后半小时都查不到。所以把 certmagic 自己的检查关掉（propagation_timeout = -1），
// 由这里检查：用配置的公网 DNS 找出权威服务器（不受内网 DNS 劫持影响），再直接用 TCP 问权威服务器
// （发往 53 端口的 UDP 查询可能命中路由器等设备的 DNS 缓存）。
package dnscheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Checked{})
}

const (
	defaultTimeout = 5 * time.Minute
	interval       = 3 * time.Second
	queryTimeout   = 5 * time.Second
)

type Checked struct {
	ProviderRaw json.RawMessage `json:"provider,omitempty" caddy:"namespace=dns.providers inline_key=name"`
	Resolvers   []string        `json:"resolvers,omitempty"`
	Timeout     caddy.Duration  `json:"timeout,omitempty"`

	inner  certmagic.DNSProvider
	logger *zap.Logger

	// CertMagic finds the zone by asking plaintext recursive DNS servers for SOA
	// records. Some networks poison or filter those replies. In that case the
	// lookup can walk all the way up to a public suffix (for example "xyz."),
	// even though the provider's own API knows the real zone. Providers that
	// implement libdns.ZoneLister (including Cloudflare) let us recover the
	// authoritative zone without changing the records' absolute DNS names.
	zoneMu      sync.Mutex
	recordZones map[string]string

	// Cloudflare's append API is non-destructive. Failed historical attempts
	// can therefore leave old _acme-challenge TXT values behind, which makes
	// the ACME server reject the new authorization. Serialize provider-backed
	// challenge mutations and remember values owned by this process so stale
	// values can be removed without deleting concurrent live challenges.
	providerMu sync.Mutex
	activeTXT  map[string]map[string]bool
}

func (Checked) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "dns.providers.sitestation_checked",
		New: func() caddy.Module { return new(Checked) },
	}
}

func (c *Checked) Provision(ctx caddy.Context) error {
	c.logger = ctx.Logger()
	val, err := ctx.LoadModule(c, "ProviderRaw")
	if err != nil {
		return fmt.Errorf("加载 DNS 服务商插件：%w", err)
	}
	p, ok := val.(certmagic.DNSProvider)
	if !ok {
		return fmt.Errorf("DNS 服务商插件 %T 不支持添加和删除记录", val)
	}
	c.inner = p
	if len(c.Resolvers) == 0 {
		return errors.New("没有配置检查用的公网 DNS")
	}
	return nil
}

func (c *Checked) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	correctedZone, correctedRecs, err := c.canonicalZone(ctx, zone, recs)
	if err != nil {
		return nil, err
	}
	if correctedZone != zone {
		c.logger.Info("corrected DNS zone reported by CertMagic",
			zap.String("certmagic_zone", zone), zap.String("provider_zone", correctedZone))
		zone, recs = correctedZone, correctedRecs
	}
	_, providerManagedZones := c.inner.(libdns.ZoneLister)
	if providerManagedZones {
		c.providerMu.Lock()
		defer c.providerMu.Unlock()
		if err := c.removeStaleTXT(ctx, zone, recs); err != nil {
			return nil, err
		}
	}
	added, err := c.inner.AppendRecords(ctx, zone, recs)
	if err != nil {
		return added, err
	}
	if providerManagedZones {
		// Providers with a zone-listing API (Cloudflare in SiteStation) have
		// already committed the TXT record over an authenticated HTTPS API.
		// Do not gate the ACME response on c.wait below: it discovers the
		// authoritative servers with plaintext DNS, which can be filtered or
		// poisoned on the same networks that require canonicalZone above.
		// CertMagic's own propagation timeout is disabled. Verify visibility
		// with encrypted DNS-over-HTTPS, then let the ACME CA verify directly via
		// Cloudflare's authoritative servers.
		for _, r := range added {
			c.rememberRecordZone(r, zone)
		}
		for _, r := range added {
			rr := r.RR()
			if rr.Type != "TXT" {
				continue
			}
			fqdn := dns.Fqdn(libdns.AbsoluteName(rr.Name, zone))
			c.markActiveTXT(fqdn, rr.Data)
			if err := c.waitDoH(ctx, fqdn, rr.Data); err != nil {
				dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				c.inner.DeleteRecords(dctx, zone, added)
				cancel()
				for _, addedRec := range added {
					c.forgetRecordZone(addedRec)
					c.unmarkActiveTXT(addedRec, zone)
				}
				return nil, err
			}
		}
		c.logger.Info("DNS record created via provider API and visible over DoH; handing off to ACME CA",
			zap.String("zone", zone), zap.Int("records", len(added)))
		return added, nil
	}
	for _, r := range added {
		c.rememberRecordZone(r, zone)
		rr := r.RR()
		if rr.Type != "TXT" {
			continue
		}
		if err := c.wait(ctx, zone, libdns.AbsoluteName(rr.Name, zone), rr.Data); err != nil {
			// 返回错误后 certmagic 不会记下这条记录，也就不会清理，这里自己删掉
			dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			c.inner.DeleteRecords(dctx, zone, added)
			return nil, err
		}
	}
	return added, nil
}

func (c *Checked) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	if _, providerManagedZones := c.inner.(libdns.ZoneLister); providerManagedZones {
		c.providerMu.Lock()
		defer c.providerMu.Unlock()
	}
	if corrected := c.recallRecordZone(recs); corrected != "" {
		zone = corrected
	}
	deleted, err := c.inner.DeleteRecords(ctx, zone, recs)
	if err == nil {
		for _, r := range recs {
			c.forgetRecordZone(r)
			c.unmarkActiveTXT(r, zone)
		}
	}
	return deleted, err
}

func (c *Checked) removeStaleTXT(ctx context.Context, zone string, desired []libdns.Record) error {
	getter, ok := c.inner.(libdns.RecordGetter)
	if !ok {
		return nil
	}
	// Only touch names that this call is about to create.
	desiredNames := make(map[string]bool)
	for _, rec := range desired {
		rr := rec.RR()
		if rr.Type == "TXT" {
			desiredNames[dns.Fqdn(libdns.AbsoluteName(rr.Name, zone))] = true
		}
	}
	if len(desiredNames) == 0 {
		return nil
	}
	existing, err := getter.GetRecords(ctx, zone)
	if err != nil {
		return fmt.Errorf("读取现有验证记录：%w", err)
	}
	var stale []libdns.Record
	for _, rec := range existing {
		rr := rec.RR()
		if rr.Type != "TXT" {
			continue
		}
		fqdn := dns.Fqdn(libdns.AbsoluteName(rr.Name, zone))
		if desiredNames[fqdn] && !c.isActiveTXT(fqdn, rr.Data) {
			stale = append(stale, rec)
		}
	}
	if len(stale) > 0 {
		c.logger.Info("removing stale ACME TXT records before creating a new challenge",
			zap.String("zone", zone), zap.Int("records", len(stale)))
		if _, err := c.inner.DeleteRecords(ctx, zone, stale); err != nil {
			return fmt.Errorf("清理旧验证记录：%w", err)
		}
	}
	return nil
}

func (c *Checked) markActiveTXT(fqdn, value string) {
	c.zoneMu.Lock()
	defer c.zoneMu.Unlock()
	if c.activeTXT == nil {
		c.activeTXT = make(map[string]map[string]bool)
	}
	if c.activeTXT[fqdn] == nil {
		c.activeTXT[fqdn] = make(map[string]bool)
	}
	c.activeTXT[fqdn][value] = true
}

func (c *Checked) isActiveTXT(fqdn, value string) bool {
	c.zoneMu.Lock()
	defer c.zoneMu.Unlock()
	return c.activeTXT[fqdn][value]
}

func (c *Checked) unmarkActiveTXT(rec libdns.Record, zone string) {
	rr := rec.RR()
	if rr.Type != "TXT" {
		return
	}
	fqdn := dns.Fqdn(libdns.AbsoluteName(rr.Name, zone))
	c.zoneMu.Lock()
	defer c.zoneMu.Unlock()
	delete(c.activeTXT[fqdn], rr.Data)
}

type dohAnswer struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// waitDoH waits until a public, encrypted DNS endpoint returns the exact TXT
// value. Plaintext UDP/TCP is deliberately avoided: it is the component that
// failed on the affected network and caused the original five-minute timeout.
func (c *Checked) waitDoH(ctx context.Context, fqdn, value string) error {
	timeout := time.Duration(c.Timeout)
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	endpoints := []string{"https://dns.google/resolve", "https://doh.pub/dns-query"}
	client := &http.Client{Timeout: queryTimeout}
	for {
		var last error
		for _, endpoint := range endpoints {
			ok, err := dohHasTXT(ctx, client, endpoint, fqdn, value)
			if ok {
				c.logger.Info("验证记录已通过加密 DNS 生效",
					zap.String("fqdn", fqdn), zap.String("resolver", endpoint))
				return nil
			}
			if err != nil {
				last = err
			}
		}
		if last == nil {
			last = errors.New("公网 DoH 尚未返回本次 TXT 值")
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("验证记录 %s 在 %s 内未通过 DoH 生效：%w", fqdn, timeout, last)
		case <-time.After(2 * time.Second):
		}
	}
}

func dohHasTXT(ctx context.Context, client *http.Client, endpoint, fqdn, value string) (bool, error) {
	q := url.Values{"name": {fqdn}, "type": {"TXT"}}
	endpoint += "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/dns-json")
	req.Header.Set("User-Agent", "sitestation-acme/1.1.3")
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("%s 返回 HTTP %d", endpoint, resp.StatusCode)
	}
	var msg dohAnswer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&msg); err != nil {
		return false, err
	}
	if msg.Status != dns.RcodeSuccess {
		return false, fmt.Errorf("%s 返回 DNS 状态 %d", endpoint, msg.Status)
	}
	for _, answer := range msg.Answer {
		if answer.Type != int(dns.TypeTXT) {
			continue
		}
		if strings.Trim(answer.Data, "\"") == value {
			return true, nil
		}
	}
	return false, nil
}

// canonicalZone repairs the zone passed by CertMagic when the provider itself
// can enumerate the zones it manages. CertMagic has already made record names
// relative to the (possibly wrong) zone, so convert them back to absolute
// names, choose the longest matching provider zone, and make them relative to
// that zone again. If no provider zone matches, preserve the original input so
// the provider can return its normal, actionable error.
func (c *Checked) canonicalZone(ctx context.Context, zone string, recs []libdns.Record) (string, []libdns.Record, error) {
	lister, ok := c.inner.(libdns.ZoneLister)
	if !ok || len(recs) == 0 {
		return zone, recs, nil
	}
	zones, err := lister.ListZones(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("获取 DNS 服务商托管区域：%w", err)
	}
	absNames := make([]string, len(recs))
	for i, rec := range recs {
		absNames[i] = dns.Fqdn(libdns.AbsoluteName(rec.RR().Name, zone))
	}
	best := ""
	for _, candidate := range zones {
		name := dns.Fqdn(strings.TrimSpace(candidate.Name))
		if name == "." {
			continue
		}
		for _, abs := range absNames {
			if dns.IsSubDomain(name, abs) && len(name) > len(best) {
				best = name
			}
		}
	}
	if best == "" {
		return zone, recs, nil
	}
	// A trailing-dot difference is not a wrong zone; keep the provider's
	// normalized zone but still make names relative to it.
	if strings.TrimSuffix(best, ".") == strings.TrimSuffix(zone, ".") {
		return best, recs, nil
	}
	rebased := make([]libdns.Record, 0, len(recs))
	for i, rec := range recs {
		rr := rec.RR()
		rr.Name = libdns.RelativeName(absNames[i], best)
		rebased = append(rebased, rr)
	}
	return best, rebased, nil
}

func recordZoneKey(rec libdns.Record) string {
	rr := rec.RR()
	return rr.Type + "\x00" + rr.Name + "\x00" + rr.Data
}

func (c *Checked) rememberRecordZone(rec libdns.Record, zone string) {
	c.zoneMu.Lock()
	defer c.zoneMu.Unlock()
	if c.recordZones == nil {
		c.recordZones = make(map[string]string)
	}
	c.recordZones[recordZoneKey(rec)] = zone
}

func (c *Checked) recallRecordZone(recs []libdns.Record) string {
	c.zoneMu.Lock()
	defer c.zoneMu.Unlock()
	for _, rec := range recs {
		if zone := c.recordZones[recordZoneKey(rec)]; zone != "" {
			return zone
		}
	}
	return ""
}

func (c *Checked) forgetRecordZone(rec libdns.Record) {
	c.zoneMu.Lock()
	defer c.zoneMu.Unlock()
	delete(c.recordZones, recordZoneKey(rec))
}

// wait 每隔几秒问一遍权威服务器，所有有回应的权威服务器都查到这条 TXT 记录才算生效。
func (c *Checked) wait(ctx context.Context, zone, fqdn, value string) error {
	timeout := time.Duration(c.Timeout)
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resolvers := withPort(c.Resolvers)
	var servers []string
	var last error
	for {
		select {
		case <-ctx.Done():
			if last == nil {
				last = errors.New("权威服务器上还查不到这条记录")
			}
			return fmt.Errorf("验证记录 %s 在 %s 内没有生效：%w", fqdn, timeout, last)
		case <-time.After(interval):
		}
		if servers == nil {
			s, err := authoritative(ctx, zone, resolvers)
			if err != nil {
				last = err
				continue
			}
			servers = s
		}
		ok, err := present(ctx, servers, fqdn, value)
		if ok {
			c.logger.Info("验证记录已在权威服务器生效", zap.String("fqdn", fqdn))
			return nil
		}
		last = err
	}
}

// authoritative 用公网递归 DNS 查出区域的权威服务器地址（ip:53）。
func authoritative(ctx context.Context, zone string, resolvers []string) ([]string, error) {
	zone = dns.Fqdn(zone)
	r, err := query(ctx, zone, dns.TypeNS, resolvers, true)
	if err != nil {
		return nil, fmt.Errorf("查 %s 的权威服务器：%w", zone, err)
	}
	var addrs []string
	for _, rr := range r.Answer {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
			a, err := query(ctx, ns.Ns, t, resolvers, true)
			if err != nil {
				continue
			}
			for _, rr := range a.Answer {
				switch v := rr.(type) {
				case *dns.A:
					addrs = append(addrs, net.JoinHostPort(v.A.String(), "53"))
				case *dns.AAAA:
					addrs = append(addrs, net.JoinHostPort(v.AAAA.String(), "53"))
				}
			}
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("没有查到 %s 的权威服务器", zone)
	}
	return addrs, nil
}

func present(ctx context.Context, servers []string, fqdn, value string) (bool, error) {
	answered := 0
	var last error
	for _, s := range servers {
		r, err := query(ctx, fqdn, dns.TypeTXT, []string{s}, false)
		if err != nil {
			last = err // 连不上的权威服务器不算数，比如本机没有 IPv6
			continue
		}
		answered++
		if !hasTXT(r, value) {
			return false, fmt.Errorf("权威服务器 %s 上还查不到这条记录", s)
		}
	}
	if answered == 0 {
		return false, fmt.Errorf("连不上权威服务器：%w", last)
	}
	return true, nil
}

func hasTXT(r *dns.Msg, value string) bool {
	for _, rr := range r.Answer {
		if t, ok := rr.(*dns.TXT); ok && strings.Join(t.Txt, "") == value {
			return true
		}
	}
	return false
}

func query(ctx context.Context, name string, qtype uint16, servers []string, recursive bool) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = recursive
	m.SetEdns0(4096, false)
	// 问递归 DNS 先用 UDP，回答被截断再用 TCP。问权威服务器先用 TCP：局域网发往 53 端口的 UDP 查询可能命中路由器等设备的
	// DNS 缓存（回答没有权威标记 aa），记录刚加上时会缓存成“不存在”；TCP 查询一般不经过这类缓存（已实测）。
	// TCP 连不上（有的网络封了 TCP 53）才退回 UDP。
	protos := []string{"udp", "tcp"}
	if !recursive {
		protos = []string{"tcp", "udp"}
	}
	var last error
	for _, s := range servers {
		for i, proto := range protos {
			cl := &dns.Client{Net: proto, Timeout: queryTimeout}
			r, _, err := cl.ExchangeContext(ctx, m, s)
			if err != nil {
				last = err
				if !recursive && i == 0 {
					continue
				}
				break
			}
			if r.Truncated && proto == "udp" {
				continue
			}
			if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
				last = fmt.Errorf("%s 返回 %s", s, dns.RcodeToString[r.Rcode])
				break
			}
			return r, nil
		}
	}
	return nil, last
}

func withPort(servers []string) []string {
	out := make([]string, 0, len(servers))
	for _, s := range servers {
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		out = append(out, s)
	}
	return out
}

var (
	_ caddy.Provisioner     = (*Checked)(nil)
	_ certmagic.DNSProvider = (*Checked)(nil)
)
