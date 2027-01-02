// Package docker is a minimal client for the Docker Engine API over a unix
// socket: just what hpanel needs to run one container per app site. The
// daemon on the other end is rootless and belongs to the hpapps user.
package docker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

var ErrNoSuchContainer = errors.New("containerul nu există")

type Client struct {
	hc   *http.Client
	base string
}

// New returns a client for the daemon at socket (a unix socket path).
func New(socket string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	return &Client{hc: &http.Client{Transport: tr}, base: "http://docker/v1.43"}
}

// NewHTTP is for tests: talk to an HTTP server instead of a socket.
func NewHTTP(baseURL string) *Client {
	return &Client{hc: http.DefaultClient, base: strings.TrimRight(baseURL, "/") + "/v1.43"}
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound && strings.HasPrefix(path, "/containers/") {
		resp.Body.Close()
		return nil, ErrNoSuchContainer
	}
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		defer resp.Body.Close()
		var e struct{ Message string }
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if json.Unmarshal(b, &e) == nil && e.Message != "" {
			return nil, fmt.Errorf("docker: %s", e.Message)
		}
		return nil, fmt.Errorf("docker: %s %s: %s", method, path, resp.Status)
	}
	return resp, nil
}

func (c *Client) Ping(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.base, "/v1.43")+"/_ping", nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// CPULimits reports whether the daemon can limit the processor of a
// container. A rootless one can only when systemd gives its user that part of
// the cgroups; without it, it refuses a container that has such a limit.
func (c *Client) CPULimits(ctx context.Context) (bool, error) {
	var info struct{ CpuCfsPeriod, CpuCfsQuota bool }
	if err := c.getJSON(ctx, "/info", &info); err != nil {
		return false, err
	}
	return info.CpuCfsPeriod && info.CpuCfsQuota, nil
}

// Pull downloads image (name[:tag] or name@digest) and waits for the pull to finish.
func (c *Client) Pull(ctx context.Context, image string) error {
	name, tag := image, "latest"
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		name, tag = image[:i], image[i+1:]
	}
	q := url.Values{"fromImage": {name}, "tag": {tag}}
	if strings.Contains(image, "@") {
		q = url.Values{"fromImage": {image}}
	}
	resp, err := c.do(ctx, http.MethodPost, "/images/create", q, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	for {
		var m struct {
			Error string `json:"error"`
		}
		if err := dec.Decode(&m); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		if m.Error != "" {
			return fmt.Errorf("docker pull %s: %s", image, m.Error)
		}
	}
}

// ImageDigest returns the exact version (name@digest) that a downloaded
// image (name:tag) points to now, "" when it is not from a registry.
func (c *Client) ImageDigest(ctx context.Context, image string) (string, error) {
	resp, err := c.do(ctx, http.MethodGet, "/images/"+image+"/json", nil, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct{ RepoDigests []string }
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	name := image
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		name = image[:i]
	}
	for _, d := range out.RepoDigests {
		if strings.HasPrefix(strings.TrimPrefix(d, "docker.io/"), name+"@") {
			return strings.TrimPrefix(d, "docker.io/"), nil
		}
	}
	return "", nil
}

// RemoveImage deletes an image that no container uses.
func (c *Client) RemoveImage(ctx context.Context, image string) error {
	return c.simple(ctx, http.MethodDelete, "/images/"+image, nil)
}

// Spec describes the container of one app site.
type Spec struct {
	Name          string
	Image         string
	Cmd           []string
	Env           []string
	WorkingDir    string
	Binds         []string // host:container[:ro]
	ContainerPort int
	HostPort      int    // published on 127.0.0.1 (ignored with NetworkMode)
	NetworkMode   string // e.g. "container:<name>" (dev); empty = default bridge
	Labels        map[string]string
	MemoryBytes   int64
	PidsLimit     int64

	User       string
	Entrypoint []string
	DropCaps   bool     // keep only the capabilities in CapAdd
	CapAdd     []string // with DropCaps
	ExtraHosts []string // name:address
	Once       bool     // not started again when it ends
	TTY        bool     // with an input, for programs that ask for a password
}

func (c *Client) Create(ctx context.Context, s Spec) (string, error) {
	port := fmt.Sprintf("%d/tcp", s.ContainerPort)
	hc := map[string]any{
		"Binds":         s.Binds,
		"RestartPolicy": map[string]any{"Name": "unless-stopped"},
		"SecurityOpt":   []string{"no-new-privileges:true"},
		"LogConfig":     map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "10m", "max-file": "3"}},
	}
	if s.MemoryBytes > 0 {
		hc["Memory"] = s.MemoryBytes
	}
	if s.PidsLimit > 0 {
		hc["PidsLimit"] = s.PidsLimit
	}
	if s.Once {
		delete(hc, "RestartPolicy")
	}
	if s.DropCaps {
		hc["CapDrop"], hc["CapAdd"] = []string{"ALL"}, s.CapAdd
	}
	if len(s.ExtraHosts) > 0 {
		hc["ExtraHosts"] = s.ExtraHosts
	}
	body := map[string]any{
		"Image":      s.Image,
		"Env":        s.Env,
		"Labels":     s.Labels,
		"HostConfig": hc,
	}
	if len(s.Cmd) > 0 {
		body["Cmd"] = s.Cmd
	}
	if len(s.Entrypoint) > 0 {
		body["Entrypoint"] = s.Entrypoint
	}
	if s.User != "" {
		body["User"] = s.User
	}
	if s.TTY {
		body["Tty"], body["OpenStdin"], body["StdinOnce"] = true, true, true
		body["AttachStdin"], body["AttachStdout"], body["AttachStderr"] = true, true, true
	}
	if s.WorkingDir != "" {
		body["WorkingDir"] = s.WorkingDir
	}
	if s.NetworkMode != "" {
		hc["NetworkMode"] = s.NetworkMode
	} else if s.ContainerPort > 0 {
		body["ExposedPorts"] = map[string]any{port: struct{}{}}
		hc["PortBindings"] = map[string]any{port: []map[string]string{{"HostIp": "127.0.0.1", "HostPort": fmt.Sprint(s.HostPort)}}}
	}
	resp, err := c.do(ctx, http.MethodPost, "/containers/create", url.Values{"name": {s.Name}}, body)
	if errors.Is(err, ErrNoSuchContainer) { // what create does not find is the image
		return "", ErrNoImage
	}
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct{ Id string }
	return out.Id, json.NewDecoder(resp.Body).Decode(&out)
}

func (c *Client) simple(ctx context.Context, method, path string, q url.Values) error {
	resp, err := c.do(ctx, method, path, q, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (c *Client) Start(ctx context.Context, name string) error {
	return c.simple(ctx, http.MethodPost, "/containers/"+url.PathEscape(name)+"/start", nil)
}

func (c *Client) Stop(ctx context.Context, name string) error {
	return c.simple(ctx, http.MethodPost, "/containers/"+url.PathEscape(name)+"/stop", url.Values{"t": {"10"}})
}

func (c *Client) Restart(ctx context.Context, name string) error {
	return c.simple(ctx, http.MethodPost, "/containers/"+url.PathEscape(name)+"/restart", url.Values{"t": {"10"}})
}

// Remove force-removes the container; a missing container is not an error.
func (c *Client) Remove(ctx context.Context, name string) error {
	err := c.simple(ctx, http.MethodDelete, "/containers/"+url.PathEscape(name), url.Values{"force": {"1"}})
	if errors.Is(err, ErrNoSuchContainer) {
		return nil
	}
	return err
}

type State struct {
	Exists    bool
	Status    string // created, running, exited, restarting...
	StartedAt time.Time
	Image     string
	Restarts  int // times Docker started it again after it stopped by itself
}

func (c *Client) Inspect(ctx context.Context, name string) (State, error) {
	resp, err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(name)+"/json", nil, nil)
	if errors.Is(err, ErrNoSuchContainer) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	defer resp.Body.Close()
	var out struct {
		State struct {
			Status    string
			StartedAt time.Time
		}
		RestartCount int
		Config       struct{ Image string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return State{}, err
	}
	return State{Exists: true, Status: out.State.Status, StartedAt: out.State.StartedAt, Image: out.Config.Image, Restarts: out.RestartCount}, nil
}

// Logs returns the last lines of stdout+stderr.
func (c *Client) Logs(ctx context.Context, name string, tail int) (string, error) {
	resp, err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(name)+"/logs",
		url.Values{"stdout": {"1"}, "stderr": {"1"}, "tail": {fmt.Sprint(tail)}, "timestamps": {"1"}}, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return "", err
	}
	return Demux(raw), nil
}

// ProjectLogs returns the last lines of all the containers of a compose
// project, in the order they were written.
func (c *Client) ProjectLogs(ctx context.Context, project string, tail int) (string, error) {
	filter, _ := json.Marshal(map[string][]string{"label": {"com.docker.compose.project=" + project}})
	resp, err := c.do(ctx, http.MethodGet, "/containers/json", url.Values{"all": {"1"}, "filters": {string(filter)}}, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var list []struct {
		ID     string `json:"Id"`
		Labels map[string]string
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return "", err
	}
	var lines []string
	for _, x := range list {
		out, err := c.Logs(ctx, x.ID, tail)
		if errors.Is(err, ErrNoSuchContainer) {
			continue // replaced meanwhile
		}
		if err != nil {
			return "", err
		}
		for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
			at, text, ok := strings.Cut(l, " ")
			if !ok && at == "" {
				continue
			}
			if len(list) > 1 {
				text = x.Labels["com.docker.compose.service"] + " | " + text
			}
			lines = append(lines, at+" "+text)
		}
	}
	slices.SortStableFunc(lines, func(a, b string) int { // each starts with its time
		x, _, _ := strings.Cut(a, " ")
		y, _, _ := strings.Cut(b, " ")
		return strings.Compare(x, y)
	})
	return strings.Join(lines[max(len(lines)-tail, 0):], "\n"), nil
}

// CopyLogs writes all that Docker keeps of stdout+stderr to w, piece by piece.
func (c *Client) CopyLogs(ctx context.Context, name string, w io.Writer) error {
	resp, err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(name)+"/logs",
		url.Values{"stdout": {"1"}, "stderr": {"1"}, "tail": {"all"}, "timestamps": {"1"}}, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	r := bufio.NewReader(resp.Body)
	for {
		h, err := r.Peek(8)
		if len(h) < 8 || (h[0] != 1 && h[0] != 2) || h[1] != 0 || h[2] != 0 || h[3] != 0 {
			if err != nil && err != io.EOF {
				return err
			}
			_, err = io.Copy(w, r) // no stream headers (TTY), or the end
			return err
		}
		n := int64(binary.BigEndian.Uint32(h[4:8]))
		_, _ = r.Discard(8)
		if _, err := io.CopyN(w, r, n); err != nil {
			return err
		}
	}
}

// Demux strips the 8-byte stream headers Docker puts on non-TTY logs.
func Demux(raw []byte) string {
	var b strings.Builder
	for len(raw) >= 8 && (raw[0] == 1 || raw[0] == 2) && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
		n := int(binary.BigEndian.Uint32(raw[4:8]))
		raw = raw[8:]
		if n > len(raw) {
			n = len(raw)
		}
		b.Write(raw[:n])
		raw = raw[n:]
	}
	b.Write(raw)
	return b.String()
}

// doRaw sends a non-JSON body (a tar build context).
func (c *Client) doRaw(ctx context.Context, method, path string, q url.Values, ctype string, body io.Reader) (*http.Response, error) {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", ctype)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	return resp, nil
}
