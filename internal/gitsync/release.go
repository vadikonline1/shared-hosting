package gitsync

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// One repository can publish several things under the same version: archives
// attached to a release (app-docker-v1.2.0.zip, app-shared-v1.2.0.zip) or
// tags per component (docker-v1.2.0, shared-v1.3.0, v1.2.0-docker). The
// variant says which one a site follows: the name without its version.

// MaxAsset is the largest release archive downloaded.
const MaxAsset = 2 << 30

var (
	tagRe       = regexp.MustCompile(`^(?:([A-Za-z0-9._/@-]*?[A-Za-z0-9])[-_/@])?v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$`)
	preRe       = regexp.MustCompile(`^(?:(?:alpha|beta|rc|pre|preview|dev|next|canary|snapshot|nightly|test)[.\d]*|[ab]?\d[\d.]*)$`)
	variantRe   = regexp.MustCompile(`^[A-Za-z0-9._+@/ -]{0,100}$`)
	versionRe   = regexp.MustCompile(`v?\d+\.\d+(?:\.\d+)*`)
	archiveExts = []string{".zip", ".tar.gz", ".tgz", ".tar"} // in order of preference
)

type version struct {
	n   [3]int
	pre string
}

// compare puts stable versions above pre-releases, then the higher number.
func (a version) compare(b version) int {
	if (a.pre == "") != (b.pre == "") {
		if a.pre == "" {
			return 1
		}
		return -1
	}
	if c := slices.Compare(a.n[:], b.n[:]); c != 0 {
		return c
	}
	return comparePre(a.pre, b.pre)
}

// comparePre orders rc2 below rc10.
func comparePre(a, b string) int {
	digits := regexp.MustCompile(`\d+|\D+`)
	x, y := digits.FindAllString(a, -1), digits.FindAllString(b, -1)
	return slices.CompareFunc(x, y, func(p, q string) int {
		m, e1 := strconv.Atoi(p)
		n, e2 := strconv.Atoi(q)
		if e1 == nil && e2 == nil {
			return cmp.Compare(m, n)
		}
		return strings.Compare(p, q)
	})
}

// parseTag splits a tag into its version and its variant ("" for a plain
// v1.2.3): what stands before the version, or after it when that is not a
// pre-release mark (v1.2.0-docker is a variant, v1.2.0-rc1 is not).
func parseTag(name string) (v version, variant string, ok bool) {
	m := tagRe.FindStringSubmatch(name)
	if m == nil {
		return v, "", false
	}
	for i := range v.n {
		v.n[i], _ = strconv.Atoi(m[i+2])
	}
	var parts, pre []string
	switch strings.ToLower(m[1]) {
	case "", "v", "ver", "version", "release":
	default:
		parts = append(parts, m[1])
	}
	for _, p := range strings.Split(m[5], "-") {
		switch {
		case p == "":
		case preRe.MatchString(strings.ToLower(p)):
			pre = append(pre, p)
		default:
			parts = append(parts, p)
		}
	}
	v.pre = strings.ToLower(strings.Join(pre, "-"))
	return v, strings.ToLower(strings.Join(parts, "-")), true
}

func archiveExt(name string) (string, int) {
	n := strings.ToLower(name)
	for i, e := range archiveExts {
		if strings.HasSuffix(n, e) {
			return e, i
		}
	}
	return "", -1
}

// assetVariant is an archive's name without extension and version, so the
// same choice fits the next release.
func assetVariant(name string, v version) string {
	ext, _ := archiveExt(name)
	s := strings.ToLower(name)
	s = s[:len(s)-len(ext)]
	// The release's own version, not another one (php8.3-app-v1.2.0).
	locs := versionRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	cut := locs[len(locs)-1]
	full, short := fmt.Sprintf("%d.%d.%d", v.n[0], v.n[1], v.n[2]), fmt.Sprintf("%d.%d", v.n[0], v.n[1])
	for _, l := range locs {
		if t := strings.TrimPrefix(s[l[0]:l[1]], "v"); t == full || t == short {
			cut = l
			break
		}
	}
	before, after := strings.TrimRight(s[:cut[0]], "-_."), strings.TrimLeft(s[cut[1]:], "-_.")
	if v.pre != "" {
		after = strings.TrimLeft(strings.TrimPrefix(after, v.pre), "-_.")
	}
	return strings.Trim(before+"-"+after, "-")
}

// pick finds the variant meant by want: the exact name, else the only one
// that contains it ("shared" for "app-shared").
func pick(want string, have []string) (string, error) {
	want = strings.ToLower(strings.TrimSpace(want))
	if slices.Contains(have, want) {
		return want, nil
	}
	var hit []string
	for _, h := range have {
		if strings.Contains(h, want) {
			hit = append(hit, h)
		}
	}
	switch len(hit) {
	case 0:
		return "", nil
	case 1:
		return hit[0], nil
	}
	return "", fmt.Errorf("varianta „%s” se potrivește cu mai multe: %s. Alege una", want, strings.Join(hit, ", "))
}

// tag is a version tag of the repository.
type tag struct {
	name, sha, variant string
	v                  version
}

// tags lists the version tags, newest first.
func (g *Git) tags(ctx context.Context, r *Repo) ([]tag, error) {
	out, err := g.run(ctx, "", r, "ls-remote", "--tags", "--refs", "--", r.URL)
	if err != nil {
		return nil, err
	}
	var tags []tag
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || !shaRe.MatchString(f[0]) {
			continue
		}
		name := strings.TrimPrefix(f[1], "refs/tags/")
		if v, variant, ok := parseTag(name); ok {
			tags = append(tags, tag{name, f[0], variant, v})
		}
	}
	slices.SortFunc(tags, func(a, b tag) int {
		return cmp.Or(b.v.compare(a.v), strings.Compare(b.name, a.name))
	})
	return tags, nil
}

func tagVariants(tags []tag) []string {
	var out []string
	for _, t := range tags {
		if t.variant != "" && !slices.Contains(out, t.variant) {
			out = append(out, t.variant)
		}
	}
	return out
}

// pickTag chooses the newest tag of a variant. Without one, the plain
// v1.2.3 tags count, or the only component there is.
func pickTag(tags []tag, want string) (*tag, error) {
	names := tagVariants(tags)
	variant := ""
	if want != "" {
		v, err := pick(want, names)
		if err != nil || v == "" {
			return nil, err
		}
		variant = v
	} else if !slices.ContainsFunc(tags, func(t tag) bool { return t.variant == "" }) {
		switch len(names) {
		case 0:
			return nil, errors.New("repository-ul nu are niciun tag de versiune (ex. v1.2.0)")
		case 1:
			variant = names[0]
		default:
			return nil, fmt.Errorf("repository-ul are mai multe serii de versiuni: %s. Alege una la „Ce se ia din release”", strings.Join(names, ", "))
		}
	}
	i := slices.IndexFunc(tags, func(t tag) bool { return t.variant == variant })
	return &tags[i], nil
}

// Asset is an archive attached to a release.
type Asset struct {
	Name    string
	Variant string
	url     string
	id      string
}

type release struct {
	tag    string
	v      version
	assets []Asset
}

// api is the releases endpoint of the repository's host: GitHub's, or the
// compatible one of Gitea and Forgejo.
func (g *Git) api(r *Repo) (base string, github bool, err error) {
	u, err := url.Parse(r.URL)
	if err != nil {
		return "", false, err
	}
	p := strings.Split(strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git"), "/")
	if u.Scheme != "https" || len(p) < 2 {
		return "", false, errors.New("adresa repository-ului nu are forma https://gazda/utilizator/proiect")
	}
	repo := url.PathEscape(p[len(p)-2]) + "/" + url.PathEscape(p[len(p)-1])
	if strings.EqualFold(u.Host, "github.com") || strings.EqualFold(u.Host, "www.github.com") {
		return "https://api.github.com/repos/" + repo, true, nil
	}
	prefix := strings.Join(p[:len(p)-2], "/")
	if prefix != "" {
		prefix = "/" + prefix
	}
	return "https://" + u.Host + prefix + "/api/v1/repos/" + repo, false, nil
}

func (g *Git) get(ctx context.Context, r *Repo, addr, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "hpanel")
	if r.Token != "" {
		req.Header.Set("Authorization", "token "+r.Token)
	}
	c := http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("redirecționare refuzată")
		}
		return nil // net/http drops Authorization on another host
	}}
	if g.HTTP != nil {
		c.Transport = g.HTTP
	}
	return c.Do(req)
}

// releases lists the releases with archives, newest version first.
func (g *Git) releases(ctx context.Context, r *Repo) ([]release, error) {
	base, github, err := g.api(r)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := g.get(ctx, r, base+"/releases?per_page=100&limit=50", "application/json")
	if err != nil {
		return nil, errors.New("lista de release-uri nu poate fi citită: serverul Git nu răspunde")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200:
	case 401, 404:
		return nil, errors.New("lista de release-uri nu e accesibilă: repository-ul e privat (cere un token cu drept de citire), nu există sau serverul Git nu e GitHub, Gitea ori Forgejo")
	case 403, 429:
		return nil, errors.New("serverul Git a refuzat cererea: limită de cereri depășită sau token fără drept de citire. Un token salvat mărește limita")
	default:
		return nil, fmt.Errorf("lista de release-uri nu poate fi citită (HTTP %d)", resp.StatusCode)
	}
	var list []struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Assets     []struct {
			ID       int64  `json:"id"`
			Name     string `json:"name"`
			Size     int64  `json:"size"`
			State    string `json:"state"`
			Updated  string `json:"updated_at"`
			Created  string `json:"created_at"`
			Download string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&list); err != nil {
		return nil, errors.New("răspuns neașteptat de la serverul Git")
	}
	var out []release
	for _, l := range list {
		v, _, ok := parseTag(l.Tag)
		if l.Draft || !ok {
			continue
		}
		if l.Prerelease && v.pre == "" {
			v.pre = "pre"
		}
		rel := release{tag: l.Tag, v: v}
		for _, a := range l.Assets {
			if _, i := archiveExt(a.Name); i < 0 || strings.ContainsAny(a.Name, "/\\") || a.State != "" && a.State != "uploaded" {
				continue
			}
			as := Asset{Name: a.Name, Variant: assetVariant(a.Name, v), url: a.Download,
				id: fmt.Sprintf("%s|%d|%s|%d|%s%s", l.Tag, a.ID, a.Name, a.Size, a.Created, a.Updated)}
			if github {
				// The only address that works for private repositories.
				as.url = fmt.Sprintf("%s/releases/assets/%d", base, a.ID)
			} else if !sameHost(as.url, base) {
				continue // never send the token elsewhere
			}
			rel.assets = append(rel.assets, as)
		}
		if len(rel.assets) > 0 {
			out = append(out, rel)
		}
	}
	slices.SortStableFunc(out, func(a, b release) int { return b.v.compare(a.v) })
	return out, nil
}

func sameHost(a, b string) bool {
	x, e1 := url.Parse(a)
	y, e2 := url.Parse(b)
	return e1 == nil && e2 == nil && x.Scheme == "https" && x.Host == y.Host
}

func (r release) variants() []string {
	var out []string
	for _, a := range r.assets {
		if !slices.Contains(out, a.Variant) {
			out = append(out, a.Variant)
		}
	}
	return out
}

// pickAsset finds the variant's archive in the newest release that has it.
// The same archive in several formats counts once.
func pickAsset(list []release, want string) (*release, *Asset, error) {
	for i := range list {
		variant, err := pick(want, list[i].variants())
		if err != nil {
			return nil, nil, err
		}
		if variant == "" {
			continue
		}
		var best *Asset
		for j := range list[i].assets {
			a := &list[i].assets[j]
			if a.Variant != variant {
				continue
			}
			if best == nil || extRank(a.Name) < extRank(best.Name) {
				best = a
			}
		}
		return &list[i], best, nil
	}
	return nil, nil, nil
}

func extRank(name string) int { _, i := archiveExt(name); return i }

// Found is what a deploy takes: a ref, or an archive attached to a release.
type Found struct {
	Ref   string // refs/heads/main, refs/tags/v1.2.0
	ID    string // changes when there is something new to deploy
	Asset *Asset
}

// Label is how the panel names it.
func (f *Found) Label() string {
	if f.Asset != nil {
		return f.Ref + " · " + f.Asset.Name
	}
	return f.Ref
}

// Find resolves the repository settings to what is newest now.
func (g *Git) Find(ctx context.Context, r *Repo) (*Found, error) {
	if r.Mode != "release" || r.Variant == "" {
		ref, sha, err := g.Remote(ctx, r)
		if err != nil {
			return nil, err
		}
		return &Found{Ref: ref, ID: sha}, nil
	}
	list, apiErr := g.releases(ctx, r)
	rel, asset, err := pickAsset(list, r.Variant)
	if err != nil {
		return nil, err
	}
	if asset != nil {
		sum := sha256.Sum256([]byte(asset.id))
		return &Found{Ref: "refs/tags/" + rel.tag, ID: hex.EncodeToString(sum[:]), Asset: asset}, nil
	}
	tags, err := g.tags(ctx, r)
	if err != nil {
		return nil, err
	}
	t, err := pickTag(tags, r.Variant)
	if err != nil {
		return nil, err
	}
	if t != nil {
		return &Found{Ref: "refs/tags/" + t.name, ID: t.sha}, nil
	}
	if apiErr != nil {
		return nil, apiErr
	}
	have := tagVariants(tags)
	if len(list) > 0 {
		have = append(list[0].variants(), have...)
	}
	if len(have) == 0 {
		return nil, fmt.Errorf("niciun release nu are varianta „%s”", r.Variant)
	}
	return nil, fmt.Errorf("niciun release nu are varianta „%s”. Există: %s", r.Variant, strings.Join(have, ", "))
}

// Variant is a choice offered in the panel.
type Variant struct {
	Name string `json:"name"`
	From string `json:"from"` // the archive or tag it means now
}

// Variants lists what the newest releases offer. The error is set only when
// nothing could be read.
func (g *Git) Variants(ctx context.Context, r *Repo) ([]Variant, error) {
	var out []Variant
	add := func(name, from string) {
		if name != "" && !slices.ContainsFunc(out, func(v Variant) bool { return v.Name == name }) {
			out = append(out, Variant{name, from})
		}
	}
	list, apiErr := g.releases(ctx, r)
	// Some archives may miss from the newest release (still building).
	for _, rel := range list[:min(5, len(list))] {
		for _, n := range rel.variants() {
			if _, a, _ := pickAsset(list, n); a != nil {
				add(n, a.Name)
			}
		}
	}
	tags, err := g.tags(ctx, r)
	if err == nil {
		for _, t := range tags {
			add(t.variant, "tag "+t.name)
		}
	}
	if len(out) == 0 {
		return nil, cmp.Or(err, apiErr)
	}
	return out, nil
}

// Download writes a release archive to dst.
func (g *Git) Download(ctx context.Context, r *Repo, a *Asset, dst string) error {
	resp, err := g.get(ctx, r, a.url, "application/octet-stream")
	if err != nil {
		return fmt.Errorf("descărcarea arhivei %s a eșuat", a.Name)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("descărcarea arhivei %s a eșuat (HTTP %d)", a.Name, resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, MaxAsset+1))
	if err = cmp.Or(err, f.Close()); err != nil {
		return fmt.Errorf("descărcarea arhivei %s s-a întrerupt: %w", a.Name, err)
	}
	if n > MaxAsset {
		return fmt.Errorf("arhiva %s e prea mare (max 2 GiB)", a.Name)
	}
	return nil
}
