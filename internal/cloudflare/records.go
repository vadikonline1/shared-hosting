package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/vadikonline1/shared-hosting/internal/dnszone"
)

// ErrNoRecord means the record was deleted in Cloudflare.
var ErrNoRecord = errors.New("înregistrarea nu mai există în Cloudflare")

func recordsPath(zone, id string) string {
	p := "/zones/" + url.PathEscape(zone) + "/dns_records"
	if id != "" {
		p += "/" + url.PathEscape(id)
	}
	return p
}

// ListRecords returns every record of a zone, with contents written as in
// dnszone (texts without quotes, host names without the final dot).
func (c *Client) ListRecords(ctx context.Context, zone string) ([]Record, error) {
	var out []Record
	seen := map[string]bool{}
	for page := 1; ; page++ {
		var list []Record
		pages, err := c.callPages(ctx, http.MethodGet, recordsPath(zone, ""), url.Values{
			"page": {strconv.Itoa(page)}, "per_page": {"500"}, "order": {"name"}}, nil, &list)
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			if !seen[r.ID] {
				seen[r.ID] = true
				out = append(out, r.canonical())
			}
		}
		if len(list) == 0 || page >= pages {
			return out, nil
		}
	}
}

// GetRecord returns one record, or ErrNoRecord.
func (c *Client) GetRecord(ctx context.Context, zone, id string) (Record, error) {
	var r Record
	err := c.call(ctx, http.MethodGet, recordsPath(zone, id), nil, nil, &r)
	return r.canonical(), gone(err)
}

// CreateRecord adds a record with its comment.
func (c *Client) CreateRecord(ctx context.Context, zone string, r Record) (Record, error) {
	var out Record
	body := r.body()
	body["comment"] = r.Comment
	err := c.call(ctx, http.MethodPost, recordsPath(zone, ""), nil, body, &out)
	return out.canonical(), err
}

// PatchRecord changes a record; its tags stay, and its comment without a new one.
func (c *Client) PatchRecord(ctx context.Context, zone, id string, r Record) (Record, error) {
	var out Record
	body := r.body()
	if r.Comment != "" {
		body["comment"] = r.Comment
	}
	err := c.call(ctx, http.MethodPatch, recordsPath(zone, id), nil, body, &out)
	return out.canonical(), gone(err)
}

// DeleteRecord removes a record; one already gone is fine.
func (c *Client) DeleteRecord(ctx context.Context, zone, id string) error {
	err := gone(c.call(ctx, http.MethodDelete, recordsPath(zone, id), nil, nil, nil))
	if errors.Is(err, ErrNoRecord) {
		return nil
	}
	return err
}

// gone recognises the answer for a record that does not exist. The callers
// have just listed the zone, so a 404 is about the record.
func gone(err error) error {
	var e *APIError
	if errors.As(err, &e) && (e.Status == http.StatusNotFound || slices.Contains(e.Codes, 81044)) {
		return ErrNoRecord
	}
	return err
}

func (r Record) canonical() Record {
	r.Name = strings.ToLower(strings.TrimSuffix(r.Name, "."))
	switch r.Type {
	case "TXT":
		r.Content = dnszone.UnquoteTXT(r.Content)
	case "CNAME", "MX":
		r.Content = strings.ToLower(strings.TrimSuffix(r.Content, "."))
	case "SRV":
		if d := r.Data; d["target"] != nil {
			r.Content = fmt.Sprintf("%v %v %v", d["weight"], d["port"], d["target"])
			if p, ok := d["priority"].(float64); ok {
				n := int(p)
				r.Priority = &n
			}
		}
		f := strings.Fields(strings.ToLower(r.Content))
		if len(f) == 3 {
			r.Content = f[0] + " " + f[1] + " " + strings.TrimSuffix(f[2], ".")
		}
	case "CAA":
		if d := r.Data; d["tag"] != nil {
			r.Content = fmt.Sprintf(`%v %v "%v"`, d["flags"], d["tag"], d["value"])
		}
	}
	return r
}

// body is what the API wants for a record in canonical form.
func (r Record) body() map[string]any {
	ttl := r.TTL
	if ttl == 0 {
		ttl = dnszone.AutoTTL
	}
	b := map[string]any{"type": r.Type, "name": r.Name, "ttl": ttl}
	if dnszone.Proxiable(r.Type) {
		b["proxied"] = r.Proxied
	}
	prio := 0
	if r.Priority != nil {
		prio = *r.Priority
	}
	switch r.Type {
	case "TXT":
		b["content"] = dnszone.QuoteTXT(r.Content)
	case "MX":
		b["content"], b["priority"] = r.Content, prio
	case "SRV":
		if f := strings.Fields(r.Content); len(f) == 3 {
			w, _ := strconv.Atoi(f[0])
			p, _ := strconv.Atoi(f[1])
			b["data"] = map[string]any{"priority": prio, "weight": w, "port": p, "target": f[2]}
		}
	case "CAA":
		if f := strings.SplitN(r.Content, " ", 3); len(f) == 3 {
			n, _ := strconv.Atoi(f[0])
			b["data"] = map[string]any{"flags": n, "tag": f[1], "value": strings.Trim(f[2], `"`)}
		}
	default:
		b["content"] = r.Content
	}
	return b
}
