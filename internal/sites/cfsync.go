package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/cloudflare"
	"github.com/vadikonline1/shared-hosting/internal/dnszone"
	"github.com/vadikonline1/shared-hosting/internal/mail"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// Two-way sync between the panel's DNS records and Cloudflare.
//
// The panel has two kinds of records: those it makes itself (host names,
// mail) and those in dns_records, added by a user or taken from Cloudflare.
// Every one that is also in Cloudflare has a link with what both sides
// looked like after the last sync, so a later difference tells which side
// changed, and a missing record on one side was deleted there. When both
// changed, the newer change wins. A record the panel makes itself that is
// changed or deleted in Cloudflare, or edited by a user (UpdateAutoDNS), is
// released: the panel stops making it and the new one is an ordinary record.
//
// Record types the panel doesn't know (NS, HTTPS, TLSA...) are left alone.

// SettingCFSync: "off" stops the regular check for changes in Cloudflare.
const SettingCFSync = "cloudflare_sync"

// CFSyncEvery is how often Cloudflare is asked for changes: it can't tell
// us about them. Its limit is 1200 requests in 5 minutes.
const CFSyncEvery = 30 * time.Second

func (m *Manager) CFSyncOn() bool { return m.Store.Setting(SettingCFSync) != "off" }

// CFState is the result of a site's last sync.
type CFState struct {
	At    time.Time
	Err   string
	Other int // records of types that exist only in Cloudflare
}

// cfResult sums up a sync.
type cfResult struct {
	Sites          int
	Pushed, Pulled int
	problems       []string
	rejected       map[string]error // by link key
	other          int
}

func (r *cfResult) add(o cfResult) {
	r.Pushed, r.Pulled, r.other = r.Pushed+o.Pushed, r.Pulled+o.Pulled, r.other+o.other
	r.problems = append(r.problems, o.problems...)
	for k, e := range o.rejected {
		r.reject(k, e)
	}
}

func (r *cfResult) reject(key string, err error) {
	if r.rejected == nil {
		r.rejected = map[string]error{}
	}
	r.rejected[key] = err
}

func (r *cfResult) err() error {
	if len(r.problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(r.problems, "; "))
}

// cfRec is a record as the two sides compare it.
type cfRec struct {
	Type, Name, Content string
	Priority            int
	TTL                 int  `json:",omitempty"`
	Proxied             bool `json:",omitempty"`
}

// core leaves out what only Cloudflare decides for automatic records.
func (r cfRec) core() cfRec { r.TTL, r.Proxied = 0, false; return r }

func (r cfRec) json() string { b, _ := json.Marshal(r); return string(b) }

func parseCFRec(s string) (r cfRec) { _ = json.Unmarshal([]byte(s), &r); return r }

func fromZone(r dnszone.Record) cfRec {
	return cfRec{Type: r.Type, Name: r.Name, Content: r.Content, Priority: r.Priority, TTL: r.TTL, Proxied: r.Proxied}
}

func fromCF(r cloudflare.Record) cfRec {
	// Written as the panel would, when it is something the panel can write.
	z := dnszone.Record{Type: r.Type, Name: r.Name, Content: r.Content, TTL: r.TTL, Proxied: r.Proxied}
	if r.Priority != nil {
		z.Priority = *r.Priority
	}
	if t := z; t.CheckFlat(r.Name) == nil {
		z = t
	}
	return fromZone(z)
}

func (r cfRec) toCF(comment string) cloudflare.Record {
	p := r.Priority
	return cloudflare.Record{Type: r.Type, Name: r.Name, Content: r.Content, TTL: r.TTL, Proxied: r.Proxied, Priority: &p, Comment: comment}
}

func (r cfRec) toStore(siteID int64) store.DNSRecord {
	return store.DNSRecord{SiteID: siteID, Name: r.Name, Type: r.Type, Content: r.Content, TTL: r.TTL, Priority: r.Priority, Proxied: r.Proxied}
}

func storeRec(r store.DNSRecord) cfRec {
	return cfRec{Type: r.Type, Name: r.Name, Content: r.Content, Priority: r.Priority, TTL: r.TTL, Proxied: r.Proxied}
}

func isAddr(typ string) bool { return typ == "A" || typ == "AAAA" || typ == "CNAME" }

// autoKind groups the records that take each other's place at a name.
func autoKind(typ, content string) string {
	switch {
	case isAddr(typ):
		return "addr"
	case typ == "TXT":
		for _, k := range []string{"spf1", "DKIM1", "DMARC1"} {
			if strings.HasPrefix(content, "v="+k) {
				return strings.ToLower(strings.TrimSuffix(k, "1"))
			}
		}
	}
	return strings.ToLower(typ)
}

func autoKey(typ, name, content string) string {
	return "auto:" + autoKind(typ, content) + " " + name
}

// mailHostKey is the record of mail.<domain>, never behind Cloudflare's
// proxy: that only passes web traffic.
func mailHostKey(site *store.Site) string { return "auto:addr " + mail.Host(site.Domain) }

// AutoName is a released record's key as people read it.
func AutoName(key string) string {
	kind, name, _ := strings.Cut(strings.TrimPrefix(key, "auto:"), " ")
	if kind == "addr" {
		kind = "A"
	}
	return strings.ToUpper(kind) + " " + name
}

func recKey(id int64) string { return "rec:" + strconv.FormatInt(id, 10) }

// acmeChallenge: written by acme.sh for a moment, not part of the zone.
func acmeChallenge(typ, name string) bool {
	return typ == "TXT" && strings.HasPrefix(name, "_acme-challenge.")
}

// cfTarget is a domain of a site that has its own part of a zone.
type cfTarget struct {
	site   *store.Site
	hosts  []store.SiteHost
	origin string
	zone   string
}

// cfOwners maps every domain served here to its site.
func (m *Manager) cfOwners() (map[string]int64, error) {
	list, err := m.Store.Sites()
	if err != nil {
		return nil, err
	}
	all, err := m.Store.AllSiteHosts()
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for i := range list {
		s := &list[i]
		out[s.Domain] = s.ID
		for _, h := range all[s.ID] {
			if parentOf(s, all[s.ID], h.Host) == "" {
				out[h.Host] = s.ID
			}
		}
	}
	return out, nil
}

// originOf is the closest domain served here that name is part of.
func originOf(owners map[string]int64, name string) string {
	for n := name; n != ""; {
		if _, ok := owners[n]; ok {
			return n
		}
		_, rest, _ := strings.Cut(n, ".")
		n = rest
	}
	return ""
}

func (m *Manager) cfTargets(site *store.Site) ([]cfTarget, error) {
	hosts, err := m.Store.SiteHosts(site.ID)
	if err != nil {
		return nil, err
	}
	var out []cfTarget
	if site.CFZone != "" {
		out = append(out, cfTarget{site, hosts, site.Domain, site.CFZone})
	}
	for _, h := range hosts {
		if h.CFZone != "" && parentOf(site, hosts, h.Host) == "" {
			out = append(out, cfTarget{site, hosts, h.Host, h.CFZone})
		}
	}
	return out, nil
}

// CFLinked reports whether any domain of the site is synced with Cloudflare.
func (m *Manager) CFLinked(site *store.Site) bool {
	t, err := m.cfTargets(site)
	return err == nil && len(t) > 0
}

// cfAutos are the records the panel makes in Cloudflare for a domain. Any
// doubt is an error: a record missing here is deleted there.
func (m *Manager) cfAutos(t cfTarget) (map[string]cfRec, error) {
	ip := net.ParseIP(m.PublicIP())
	if ip == nil {
		return nil, errors.New("IP-ul public al serverului nu e setat (Setări)")
	}
	var names []string
	if t.origin == t.site.Domain {
		names = m.dnsNames(t.site)
	}
	for _, h := range t.hosts {
		if h.Host == t.origin || under(h.Host, t.origin) {
			names = append(names, hostNames(t.site, t.hosts, h.Host)...)
		}
	}
	recs := make([]dnszone.Record, 0, len(names)+4)
	for _, n := range names {
		recs = append(recs, dnszone.Record{Name: n, Type: addrType(ip), Content: ip.String()})
	}
	if t.origin == t.site.Domain && m.Store.MailEnabled(t.site.ID) {
		list, err := m.MailRecords(t.site)
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			recs = append(recs, dnszone.Record{Name: r.Name, Type: r.Type, Content: r.Content, Priority: r.Priority})
		}
	}
	hostRecs, err := m.hostMailIn(t.origin)
	if err != nil {
		return nil, err
	}
	for _, r := range hostRecs {
		recs = append(recs, dnszone.Record{Name: r.Name, Type: r.Type, Content: r.Content})
	}
	out := map[string]cfRec{}
	for _, r := range recs {
		if err := r.Check(t.origin); err != nil {
			return nil, fmt.Errorf("%s %s: %w", r.Type, r.Name, err)
		}
		out[autoKey(r.Type, r.Name, r.Content)] = fromZone(r).core()
	}
	return out, nil
}

// syncTargets syncs domains, asking Cloudflare once for each zone. m.cfMu
// must be held.
func (m *Manager) syncTargets(ctx context.Context, targets []cfTarget) (cfResult, error) {
	var res cfResult
	c, err := m.dns()
	if err != nil {
		return res, err
	}
	owners, err := m.cfOwners()
	if err != nil {
		return res, err
	}
	zones := map[string][]cloudflare.Record{}
	bySite := map[int64]*cfResult{}
	for _, t := range targets {
		one := bySite[t.site.ID]
		if one == nil {
			one = &cfResult{}
			bySite[t.site.ID] = one
		}
		list, ok := zones[t.zone]
		if !ok {
			if list, err = c.ListRecords(ctx, t.zone); err != nil {
				one.problems = append(one.problems, t.origin+": "+err.Error())
				continue
			}
			zones[t.zone] = list
		}
		s := &cfSync{m: m, c: c, t: t, owners: owners}
		if err := s.run(ctx, list); err != nil {
			s.res.problems = append(s.res.problems, t.origin+": "+err.Error())
		}
		one.add(s.res)
	}
	for id, one := range bySite {
		m.setCFState(id, one)
		res.add(*one)
	}
	res.Sites = len(bySite)
	if res.Pulled > 0 {
		m.syncLocalDNSOnly()
	}
	return res, nil
}

func (m *Manager) setCFState(id int64, r *cfResult) {
	st := CFState{At: time.Now(), Other: r.other}
	if err := r.err(); err != nil {
		st.Err = err.Error()
	}
	m.cfStMu.Lock()
	defer m.cfStMu.Unlock()
	if m.cfStates == nil {
		m.cfStates = map[int64]CFState{}
	}
	if st.Err != "" && m.cfStates[id].Err != st.Err {
		log.Printf("sincronizare Cloudflare: %s", st.Err)
	}
	m.cfStates[id] = st
}

// CFState is the last sync of a site (zero before the first one).
func (m *Manager) CFState(id int64) CFState {
	m.cfStMu.Lock()
	defer m.cfStMu.Unlock()
	return m.cfStates[id]
}

// cfSync is one sync of one domain.
type cfSync struct {
	m      *Manager
	c      DNSProvider
	t      cfTarget
	owners map[string]int64
	res    cfResult
}

func (s *cfSync) logf(format string, a ...any) {
	log.Printf("DNS Cloudflare %s: %s", s.t.origin, fmt.Sprintf(format, a...))
}

func (s *cfSync) problem(what string, r cfRec, err error) {
	s.res.problems = append(s.res.problems, fmt.Sprintf("%s %s %s: %v", what, r.Type, r.Name, err))
}

func (s *cfSync) link(key string, here cfRec, there cloudflare.Record) error {
	return s.m.Store.SetDNSLink(s.t.site.ID, store.DNSLink{Key: key, Zone: s.t.zone, CFID: there.ID,
		Here: here.json(), There: fromCF(there).json(), Modified: there.ModifiedOn.UnixMilli()})
}

func (s *cfSync) create(ctx context.Context, key string, here, want cfRec) error {
	comment := cloudflare.Marker
	if strings.HasPrefix(key, "rec:") {
		comment = cloudflare.UserMarker
	}
	r, err := s.c.CreateRecord(ctx, s.t.zone, want.toCF(comment))
	if err != nil {
		if cloudflare.Rejected(err) {
			s.res.reject(key, err)
		}
		s.problem("creare", want, err)
		return nil
	}
	s.res.Pushed++
	return s.link(key, here, r)
}

// push makes the record in Cloudflare like want.
func (s *cfSync) push(ctx context.Context, key string, here, want cfRec, old cloudflare.Record) error {
	if old.Type != want.Type {
		if err := s.c.DeleteRecord(ctx, s.t.zone, old.ID); err != nil {
			s.problem("ștergere", fromCF(old), err)
			return nil
		}
		if err := s.m.Store.DeleteDNSLink(s.t.site.ID, key); err != nil {
			return err
		}
		return s.create(ctx, key, here, want)
	}
	comment := ""
	if strings.HasPrefix(key, "rec:") && old.Comment == cloudflare.Marker {
		comment = cloudflare.UserMarker // an automatic one that the user changed
	}
	r, err := s.c.PatchRecord(ctx, s.t.zone, old.ID, want.toCF(comment))
	if err != nil {
		if cloudflare.Rejected(err) {
			s.res.reject(key, err)
		}
		s.problem("modificare", want, err)
		return nil
	}
	s.res.Pushed++
	return s.link(key, here, r)
}

// release stops making an automatic record.
func (s *cfSync) release(key string, why string) error {
	s.res.Pulled++
	s.logf("%s %s: panelul nu o mai gestionează", strings.TrimPrefix(key, "auto:"), why)
	if err := s.m.Store.SetReleasedDNS(s.t.site.ID, key, true); err != nil {
		return err
	}
	return s.m.Store.DeleteDNSLink(s.t.site.ID, key)
}

func (s *cfSync) dropRec(id int64) error {
	if err := s.m.Store.DeleteDNSRecord(s.t.site.ID, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return s.m.Store.DeleteDNSLink(s.t.site.ID, recKey(id))
}

// supported is r as the panel can keep it.
func (s *cfSync) supported(r cfRec) bool {
	z := dnszone.Record{Type: r.Type, Name: r.Name, Content: r.Content, TTL: r.TTL, Priority: r.Priority, Proxied: r.Proxied}
	return z.CheckFlat(s.t.origin) == nil
}

func (s *cfSync) run(ctx context.Context, all []cloudflare.Record) error {
	st, id := s.m.Store, s.t.site.ID
	mine := func(name string) bool { return originOf(s.owners, name) == s.t.origin }

	autos, err := s.m.cfAutos(s.t)
	if err != nil {
		return err
	}
	released, err := st.ReleasedDNS(id)
	if err != nil {
		return err
	}
	links, err := st.DNSLinks(id)
	if err != nil {
		return err
	}
	list, err := st.DNSRecords(id)
	if err != nil {
		return err
	}

	// Without mail.<domain>, MX and SPF, which come after it, name the server.
	release := func(key, why string) error {
		if err := s.release(key, why); err != nil || key != mailHostKey(s.t.site) {
			return err
		}
		now, err := s.m.cfAutos(s.t)
		if err != nil {
			return err
		}
		for k := range autos {
			if a, ok := now[k]; ok && k != key {
				autos[k] = a
			}
		}
		return nil
	}

	recs := map[string]store.DNSRecord{}
	for _, r := range list {
		if s.owners[originOf(s.owners, r.Name)] != id {
			// Now part of another site, or of a domain that left this one.
			if err := s.dropRec(r.ID); err != nil {
				return err
			}
			delete(links, recKey(r.ID))
		} else if mine(r.Name) {
			recs[recKey(r.ID)] = r
		}
	}
	for key := range released {
		_, name, _ := strings.Cut(key, " ")
		if a, ok := autos[key]; !mine(name) {
			continue
		} else if !ok { // the host or mail is gone: a new one starts afresh
			if err := st.SetReleasedDNS(id, key, false); err != nil {
				return err
			}
		} else if slices.ContainsFunc(slices.Collect(maps.Values(recs)), func(r store.DNSRecord) bool { return storeRec(r).core() == a }) {
			// Put back as the panel makes it: it is the panel's again.
			if err := st.SetReleasedDNS(id, key, false); err != nil {
				return err
			}
		} else {
			delete(autos, key)
		}
	}
	for _, a := range autos {
		for key, r := range recs {
			if storeRec(r).core() == a {
				if err := s.dropRec(r.ID); err != nil {
					return err
				}
				delete(recs, key)
				delete(links, key)
			}
		}
	}

	// What is in Cloudflare now; deleted ones leave the map as we go.
	there := map[string]cloudflare.Record{}
	for _, r := range all {
		if mine(r.Name) && !acmeChallenge(r.Type, r.Name) {
			there[r.ID] = r
		}
	}
	taken := map[string]bool{} // linked records in Cloudflare
	done := map[string]bool{}  // linked records of the panel

	for _, key := range slices.Sorted(maps.Keys(links)) {
		l := links[key]
		was := parseCFRec(l.There)
		if s.owners[originOf(s.owners, was.Name)] == id && !mine(was.Name) {
			continue // another domain of this site
		}
		if !mine(was.Name) || l.Zone != s.t.zone {
			if err := st.DeleteDNSLink(id, key); err != nil {
				return err
			}
			continue
		}
		auto, isAuto := autos[key]
		rec, isRec := recs[key]
		here := auto
		if isRec {
			here = storeRec(rec)
		}
		remote, ok := there[l.CFID]
		if !ok {
			// Only a record Cloudflare says is gone counts as deleted.
			if _, err := s.c.GetRecord(ctx, s.t.zone, l.CFID); !errors.Is(err, cloudflare.ErrNoRecord) {
				done[key] = true
				if err != nil {
					s.problem("citire", was, err)
				}
				continue
			}
			switch {
			case isAuto:
				if err := release(key, "a fost ștearsă în Cloudflare"); err != nil {
					return err
				}
				done[key] = true
			case isRec && here.json() == l.Here:
				s.logf("%s %s ștearsă în Cloudflare", here.Type, here.Name)
				s.res.Pulled++
				if err := s.dropRec(rec.ID); err != nil {
					return err
				}
				done[key] = true
			default: // changed here since: made again below
				if err := st.DeleteDNSLink(id, key); err != nil {
					return err
				}
			}
			continue
		}
		now := fromCF(remote)
		if remote.ModifiedOn.UnixMilli() < l.Modified {
			// An old answer, from before our last change.
			taken[remote.ID], done[key] = true, true
			continue
		}

		if !isAuto && !isRec { // deleted in the panel
			if now.core() == was.core() {
				if err := s.c.DeleteRecord(ctx, s.t.zone, remote.ID); err != nil {
					taken[remote.ID] = true
					s.problem("ștergere", now, err)
					continue
				}
				s.res.Pushed++
				delete(there, remote.ID)
			} // else changed in Cloudflare meanwhile: taken over below
			if err := st.DeleteDNSLink(id, key); err != nil {
				return err
			}
			continue
		}

		taken[remote.ID], done[key] = true, true
		hereChanged := here.json() != l.Here
		switch {
		case isAuto && now.core() != was.core() && now.core() != here:
			delete(taken, remote.ID)
			err = release(key, "a fost modificată în Cloudflare")
		case isAuto && now.core() != here && hereChanged:
			want := here
			want.TTL, want.Proxied = now.TTL, now.Proxied
			err = s.push(ctx, key, here, want, remote)
		case isAuto:
			if hereChanged || now != was {
				err = s.link(key, here, remote)
			}
		case now == here:
			if hereChanged || now != was {
				err = s.link(key, here, remote)
			}
		case now != was && (!hereChanged || remote.ModifiedOn.Unix() >= rec.UpdatedAt):
			s.res.Pulled++
			if !s.supported(now) {
				delete(taken, remote.ID)
				err = s.dropRec(rec.ID)
				break
			}
			s.logf("%s %s modificată în Cloudflare", now.Type, now.Name)
			n := now.toStore(id)
			n.ID, n.UpdatedAt = rec.ID, remote.ModifiedOn.Unix()
			if err = st.UpdateDNSRecord(&n); errors.Is(err, store.ErrNotFound) {
				err = nil // deleted here this moment: the next sync sees it
			} else if err == nil {
				err = s.link(key, now, remote)
			}
		case hereChanged:
			err = s.push(ctx, key, here, here, remote)
		}
		if err != nil {
			return err
		}
	}

	// Automatic records that aren't in Cloudflare yet. One of the same kind
	// that somebody else made there stays, instead of ours.
	for _, key := range slices.Sorted(maps.Keys(autos)) {
		if done[key] {
			continue
		}
		a := autos[key]
		var same *cloudflare.Record
		other := false
		for rid, r := range there {
			switch {
			case r.Name != a.Name || autoKind(r.Type, r.Content) != autoKind(a.Type, a.Content):
			case fromCF(r).core() == a && !taken[rid]:
				same = &r
			default:
				other = true
			}
		}
		switch {
		case same != nil:
			taken[same.ID] = true
			err = s.link(key, a, *same)
		case other:
			err = release(key, "există deja altfel în Cloudflare")
		default:
			want := a
			want.TTL = dnszone.AutoTTL
			want.Proxied = s.t.site.CFProxied && isAddr(a.Type) && key != mailHostKey(s.t.site)
			err = s.create(ctx, key, a, want)
		}
		if err != nil {
			return err
		}
	}

	for _, key := range slices.Sorted(maps.Keys(recs)) {
		if done[key] {
			continue
		}
		rec := recs[key]
		here := storeRec(rec)
		var same *cloudflare.Record
		clash := false
		for rid, r := range there {
			if r.Name != here.Name {
				continue
			}
			if !taken[rid] && fromCF(r).core() == here.core() {
				same = &r
			} else if isAddr(r.Type) && isAddr(here.Type) && (r.Type == "CNAME" || here.Type == "CNAME") {
				clash = true
			}
		}
		switch {
		case same != nil:
			taken[same.ID] = true
			now := fromCF(*same)
			if now != here {
				n := now.toStore(id)
				n.ID, n.UpdatedAt = rec.ID, same.ModifiedOn.Unix()
				if err = st.UpdateDNSRecord(&n); err != nil {
					break
				}
				s.res.Pulled++
			}
			err = s.link(key, now, *same)
		case clash:
			s.logf("%s %s înlocuită cu cea din Cloudflare", here.Type, here.Name)
			s.res.Pulled++
			err = s.dropRec(rec.ID)
		default:
			err = s.create(ctx, key, here, here)
		}
		if err != nil {
			return err
		}
	}

	// The rest was made in Cloudflare.
	for _, rid := range slices.Sorted(maps.Keys(there)) {
		if taken[rid] {
			continue
		}
		r := there[rid]
		now := fromCF(r)
		if !s.supported(now) {
			s.res.other++
			continue
		}
		n := now.toStore(id)
		n.UpdatedAt = r.ModifiedOn.Unix()
		if err := st.AddDNSRecord(&n); err != nil {
			return err
		}
		if err := s.link(recKey(n.ID), now, r); err != nil {
			return err
		}
		s.logf("%s %s preluată din Cloudflare", now.Type, now.Name)
		s.res.Pulled++
	}
	return s.noteSite()
}

// noteSite records the proxy state of the domain, and the zone of subdomains
// that got their records here.
func (s *cfSync) noteSite() error {
	if site := s.t.site; s.t.origin == site.Domain {
		links, err := s.m.Store.DNSLinks(site.ID)
		if err != nil {
			return err
		}
		if l, ok := links["auto:addr "+site.Domain]; ok {
			if on := parseCFRec(l.There).Proxied; on != site.CFProxied {
				if err := s.m.Store.SetSiteZone(site.ID, site.CFZone, on); err != nil {
					return err
				}
			}
		}
	}
	for _, h := range s.t.hosts {
		if h.CFZone == "" && under(h.Host, s.t.origin) {
			if err := s.m.Store.SetHostZone(h.ID, s.t.zone); err != nil {
				return err
			}
		}
	}
	return nil
}

// syncSiteLocked syncs the linked domains of a site.
func (m *Manager) syncSiteLocked(ctx context.Context, id int64) (cfResult, error) {
	site, err := m.Store.Site(id)
	if err != nil {
		return cfResult{}, err
	}
	targets, err := m.cfTargets(site)
	if err != nil || len(targets) == 0 {
		return cfResult{}, err
	}
	return m.syncTargets(ctx, targets)
}

// SyncSiteCF syncs one site with Cloudflare, both ways.
func (m *Manager) SyncSiteCF(ctx context.Context, id int64) (string, error) {
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	res, err := m.syncSiteLocked(ctx, id)
	if err == nil {
		err = res.err()
	}
	return res.summary(), err
}

func (r cfResult) summary() string {
	if r.Pushed+r.Pulled == 0 {
		return "panelul și Cloudflare sunt la fel"
	}
	return fmt.Sprintf("%d schimbări trimise în Cloudflare, %d preluate din Cloudflare", r.Pushed, r.Pulled)
}

// linkZones finds the Cloudflare zone of domains that don't have one yet.
// Nothing is overwritten there: the sync only adds what is missing.
func (m *Manager) linkZones(ctx context.Context) error {
	c, err := m.dns()
	if err != nil {
		return err
	}
	list, err := m.Store.Sites()
	if err != nil {
		return err
	}
	for i := range list {
		s := &list[i]
		hosts, err := m.Store.SiteHosts(s.ID)
		if err != nil {
			return err
		}
		if s.CFZone == "" {
			zone, _, err := c.ZoneFor(ctx, s.Domain)
			if err == nil {
				err = m.Store.SetSiteZone(s.ID, zone, s.CFProxied)
			}
			if err != nil && !errors.Is(err, cloudflare.ErrNoZone) {
				return err
			}
		}
		for _, h := range hosts {
			if h.CFZone != "" || parentOf(s, hosts, h.Host) != "" {
				continue
			}
			zone, _, err := c.ZoneFor(ctx, h.Host)
			if err == nil {
				err = m.Store.SetHostZone(h.ID, zone)
			}
			if err != nil && !errors.Is(err, cloudflare.ErrNoZone) {
				return err
			}
		}
	}
	return nil
}

// SyncAllCF syncs every site with Cloudflare; with link, also those that
// weren't connected yet but whose domain is in the account.
func (m *Manager) SyncAllCF(ctx context.Context, link bool) (string, error) {
	if link {
		m.cfMu.Lock()
		err := m.linkZones(ctx)
		m.cfMu.Unlock()
		if err != nil {
			return "", err
		}
	}
	list, err := m.Store.Sites()
	if err != nil {
		return "", err
	}
	// Zone by zone, so that a change made in the panel doesn't wait for all.
	zones := map[string]map[int64]bool{}
	for i := range list {
		ts, err := m.cfTargets(&list[i])
		if err != nil {
			return "", err
		}
		for _, t := range ts {
			if zones[t.zone] == nil {
				zones[t.zone] = map[int64]bool{}
			}
			zones[t.zone][t.site.ID] = true
		}
	}
	m.cfZones.Store(int64(len(zones)))
	var res cfResult
	seen := map[int64]bool{}
	for _, z := range slices.Sorted(maps.Keys(zones)) {
		one, err := m.syncZone(ctx, z, zones[z])
		if err != nil {
			return "", err
		}
		res.add(one)
		maps.Copy(seen, zones[z])
	}
	if len(zones) == 0 {
		return "niciun domeniu al site-urilor nu e în contul Cloudflare", nil
	}
	return fmt.Sprintf("%d site-uri verificate: %s", len(seen), res.summary()), res.err()
}

func (m *Manager) syncZone(ctx context.Context, zone string, ids map[int64]bool) (cfResult, error) {
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	var targets []cfTarget
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		site, err := m.Store.Site(id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return cfResult{}, err
		}
		ts, err := m.cfTargets(site)
		if err != nil {
			return cfResult{}, err
		}
		for _, t := range ts {
			if t.zone == zone {
				targets = append(targets, t)
			}
		}
	}
	return m.syncTargets(ctx, targets)
}

func (m *Manager) cfKicks() chan struct{} {
	m.cfKickNew.Do(func() { m.cfKick = make(chan struct{}, 1) })
	return m.cfKick
}

// KickCF asks CFSyncLoop to sync now: something changed in the panel.
func (m *Manager) KickCF() {
	select {
	case m.cfKicks() <- struct{}{}:
	default:
	}
}

// CFSyncLoop keeps Cloudflare and the panel the same until ctx ends: soon
// after a change in the panel, and regularly for changes in Cloudflare.
func (m *Manager) CFSyncLoop(ctx context.Context) {
	t := time.NewTimer(10 * time.Second)
	defer t.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.cfKicks():
			t.Reset(time.Second) // more changes may follow
			continue
		case <-t.C:
		}
		// At most one zone a second, a quarter of what Cloudflare allows.
		wait := max(CFSyncEvery, time.Duration(m.cfZones.Load())*time.Second)
		if m.CFSyncOn() && m.Store.Setting(SettingCFToken) != "" {
			c, cancel := context.WithTimeout(ctx, 5*time.Minute)
			_, err := m.SyncAllCF(c, false)
			cancel()
			if err != nil {
				fails = min(fails+1, 4)
				wait <<= fails
			} else {
				fails = 0
			}
		}
		t.Reset(wait)
	}
}

// ReleasedRecords lists the automatic records the panel no longer makes, by key.
func (m *Manager) ReleasedRecords(site *store.Site) []string {
	rel, _ := m.Store.ReleasedDNS(site.ID)
	return slices.Sorted(maps.Keys(rel))
}

// RestoreAutoDNS makes the panel manage an automatic record again, in place
// of the ones of that kind at its name.
func (m *Manager) RestoreAutoDNS(ctx context.Context, siteID int64, key string) error {
	m.cfMu.Lock()
	defer m.cfMu.Unlock()
	rel, err := m.Store.ReleasedDNS(siteID)
	if err != nil {
		return err
	}
	if !rel[key] {
		return store.ErrNotFound
	}
	recs, err := m.Store.DNSRecords(siteID)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if autoKey(r.Type, r.Name, r.Content) == key {
			// Its link stays: the sync deletes it in Cloudflare too.
			if err := m.Store.DeleteDNSRecord(siteID, r.ID); err != nil {
				return err
			}
		}
	}
	if err := m.Store.SetReleasedDNS(siteID, key, false); err != nil {
		return err
	}
	if err := m.SyncLocalDNS(); err != nil {
		return err
	}
	res, err := m.syncSiteLocked(ctx, siteID)
	return errors.Join(err, res.err())
}

// setProxied turns Cloudflare's proxy on or off for the site's own names.
func (m *Manager) setProxied(ctx context.Context, c DNSProvider, site *store.Site, on bool) error {
	links, err := m.Store.DNSLinks(site.ID)
	if err != nil {
		return err
	}
	for key, l := range links {
		r := parseCFRec(l.There)
		if !strings.HasPrefix(key, "auto:addr ") || r.Proxied == on || on && key == mailHostKey(site) {
			continue
		}
		r.Proxied, r.TTL = on, dnszone.AutoTTL
		got, err := c.PatchRecord(ctx, l.Zone, l.CFID, r.toCF(""))
		if err != nil {
			return err
		}
		l.There, l.Modified = fromCF(got).json(), got.ModifiedOn.UnixMilli()
		if err := m.Store.SetDNSLink(site.ID, l); err != nil {
			return err
		}
	}
	return nil
}

// cfRemoval deletes the records of a site from Cloudflare after the site is
// gone from the store; it is prepared before.
func (m *Manager) cfRemoval(site *store.Site, hosts []store.SiteHost) func(context.Context) {
	links, _ := m.Store.DNSLinks(site.ID)
	rel, _ := m.Store.ReleasedDNS(site.ID)
	names := map[string][]string{}
	if site.CFZone != "" {
		names[site.CFZone] = m.dnsNames(site)
	}
	for _, h := range hosts {
		if h.CFZone != "" {
			names[h.CFZone] = append(names[h.CFZone], hostNames(site, hosts, h.Host)...)
		}
	}
	return func(ctx context.Context) {
		if len(names) == 0 {
			return
		}
		c, err := m.dns()
		if err != nil {
			log.Printf("ștergere DNS %s: %v", site.Domain, err)
			return
		}
		m.cfMu.Lock()
		defer m.cfMu.Unlock()
		for zone, list := range names {
			for _, n := range list {
				if rel["auto:addr "+n] {
					continue
				}
				if err := c.DeleteOwned(ctx, zone, n); err != nil {
					log.Printf("ștergere DNS %s: %v", n, err)
				}
			}
		}
		// Records added in the panel; those made in Cloudflare stay there.
		for _, l := range links {
			r, err := c.GetRecord(ctx, l.Zone, l.CFID)
			if err == nil && (r.Comment == cloudflare.UserMarker || r.Comment == cloudflare.Marker && strings.HasPrefix(l.Key, "auto:")) {
				err = c.DeleteRecord(ctx, l.Zone, l.CFID)
			}
			if err != nil && !errors.Is(err, cloudflare.ErrNoRecord) {
				log.Printf("ștergere DNS %s: %v", parseCFRec(l.There).Name, err)
			}
		}
	}
}
