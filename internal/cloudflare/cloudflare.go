// Package cloudflare manages DNS records through the Cloudflare API v4 with
// a scoped API token (Zone:Read + DNS:Edit). Records hpanel creates by itself
// carry the comment "hpanel": DeleteOwned touches only those. The two-way
// sync (records.go) also changes and deletes records it has linked.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	Marker = "hpanel"
	// UserMarker is on records a user added in the panel, so that turning
	// off mail or a host never takes them along.
	UserMarker = "hpanel: adăugată din panel"
)

var ErrNoZone = errors.New("domeniul nu e în contul Cloudflare al acestui token")

type Client struct {
	Token   string
	BaseURL string // default https://api.cloudflare.com/client/v4
	HTTP    *http.Client
}

func New(token string) *Client {
	return &Client{Token: token, BaseURL: "https://api.cloudflare.com/client/v4", HTTP: &http.Client{Timeout: 20 * time.Second}}
}

type apiResp struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int
		Message string
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

// APIError is an answer from Cloudflare that says no.
type APIError struct {
	Status int
	Codes  []int
	msg    string
}

func (e *APIError) Error() string { return "cloudflare: " + e.msg }

// Rejected reports whether err means Cloudflare refuses the record itself,
// so trying again later is pointless (unlike a bad token, a rate limit or a
// network error).
func Rejected(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status >= 400 && e.Status < 500 &&
		e.Status != http.StatusUnauthorized && e.Status != http.StatusForbidden && e.Status != http.StatusTooManyRequests
}

func (c *Client) call(ctx context.Context, method, path string, q url.Values, body, out any) error {
	_, err := c.callPages(ctx, method, path, q, body, out)
	return err
}

// callPages is call that also returns the number of result pages.
func (c *Client) callPages(ctx context.Context, method, path string, q url.Values, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	u := c.BaseURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("cloudflare: %w", err)
	}
	defer resp.Body.Close()
	var r apiResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&r); err != nil {
		return 0, fmt.Errorf("cloudflare: %s: %w", resp.Status, err)
	}
	if !r.Success {
		var msgs []string
		ae := &APIError{Status: resp.StatusCode}
		for _, e := range r.Errors {
			msgs = append(msgs, e.Message)
			ae.Codes = append(ae.Codes, e.Code)
		}
		ae.msg = strings.Join(msgs, "; ")
		return 0, ae
	}
	if out != nil {
		return r.ResultInfo.TotalPages, json.Unmarshal(r.Result, out)
	}
	return r.ResultInfo.TotalPages, nil
}

// Verify checks that the token is valid and active.
func (c *Client) Verify(ctx context.Context) error {
	var out struct{ Status string }
	if err := c.call(ctx, http.MethodGet, "/user/tokens/verify", nil, nil, &out); err != nil {
		return err
	}
	if out.Status != "active" {
		return fmt.Errorf("cloudflare: token %s", out.Status)
	}
	return nil
}

// ZoneFor finds the zone that holds domain by trying its parent names:
// shop.example.co.uk -> shop.example.co.uk, example.co.uk, co.uk.
func (c *Client) ZoneFor(ctx context.Context, domain string) (id, name string, err error) {
	labels := strings.Split(domain, ".")
	for i := 0; i < len(labels)-1; i++ {
		cand := strings.Join(labels[i:], ".")
		var zones []struct{ ID, Name string }
		if err := c.call(ctx, http.MethodGet, "/zones", url.Values{"name": {cand}}, nil, &zones); err != nil {
			return "", "", err
		}
		if len(zones) > 0 {
			return zones[0].ID, zones[0].Name, nil
		}
	}
	return "", "", ErrNoZone
}

type Record struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment,omitempty"`
	// Priority is used by MX records only.
	Priority *int `json:"priority,omitempty"`
	// Data holds the parts of SRV and CAA records.
	Data map[string]any `json:"data,omitempty"`
	// ModifiedOn is set by Cloudflare.
	ModifiedOn time.Time `json:"modified_on,omitzero"`
}

// ErrForeign means a record of that kind exists and hpanel did not create it,
// so it is left alone (e.g. an MX pointing to Google Workspace).
var ErrForeign = errors.New("există deja o înregistrare care nu a fost creată de hpanel")

// Ensure creates r, or updates the record of the same type and name that
// hpanel created earlier. sameKind narrows which existing records count
// (e.g. only "v=spf1" TXT records); nil means all of that type and name.
// A matching record not created by hpanel is not touched: ErrForeign.
func (c *Client) Ensure(ctx context.Context, zone string, r Record, sameKind func(Record) bool) error {
	existing, err := c.records(ctx, zone, r.Type, r.Name)
	if err != nil {
		return err
	}
	r.Comment = Marker
	if r.TTL == 0 {
		r.TTL = 1
	}
	for _, e := range existing {
		if sameKind != nil && !sameKind(e) {
			continue
		}
		if e.Comment != Marker {
			return ErrForeign
		}
		return c.call(ctx, http.MethodPut, "/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(e.ID), nil, r, nil)
	}
	return c.call(ctx, http.MethodPost, "/zones/"+url.PathEscape(zone)+"/dns_records", nil, r, nil)
}

func (c *Client) records(ctx context.Context, zone, typ, name string) ([]Record, error) {
	var out []Record
	err := c.call(ctx, http.MethodGet, "/zones/"+url.PathEscape(zone)+"/dns_records", url.Values{"type": {typ}, "name": {name}}, nil, &out)
	return out, err
}

// Upsert makes name point to content (A or AAAA). An existing record of the
// same type and name is updated in place.
func (c *Client) Upsert(ctx context.Context, zone, typ, name, content string, proxied bool) error {
	existing, err := c.records(ctx, zone, typ, name)
	if err != nil {
		return err
	}
	rec := Record{Type: typ, Name: name, Content: content, TTL: 1, Proxied: proxied, Comment: Marker}
	if len(existing) > 0 {
		return c.call(ctx, http.MethodPut, "/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(existing[0].ID), nil, rec, nil)
	}
	return c.call(ctx, http.MethodPost, "/zones/"+url.PathEscape(zone)+"/dns_records", nil, rec, nil)
}

// DeleteOwned removes A/AAAA records named name that hpanel created.
func (c *Client) DeleteOwned(ctx context.Context, zone, name string) error {
	return c.DeleteOwnedTypes(ctx, zone, name, "A", "AAAA")
}

// DeleteOwnedTypes removes records of the given types named name that
// hpanel created.
func (c *Client) DeleteOwnedTypes(ctx context.Context, zone, name string, types ...string) error {
	for _, typ := range types {
		recs, err := c.records(ctx, zone, typ, name)
		if err != nil {
			return err
		}
		for _, r := range recs {
			if r.Comment != Marker {
				continue
			}
			if err := c.call(ctx, http.MethodDelete, "/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(r.ID), nil, nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}
